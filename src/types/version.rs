// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fmt;

#[derive(Debug, Clone)]
pub struct Version {
    debian: bool,
    pub epoch: u32,
    pub version: String,
    pub release: String,
}

impl Version {
    pub fn parse(ver: &str) -> Self {
        let (epoch, rest) = if let Some((e, r)) = ver.split_once(':') {
            (e.parse().unwrap_or(0), r)
        } else {
            (0, ver)
        };
        let (version, release) = rest.rsplit_once('-').unwrap_or((rest, ""));
        Self {
            debian: false,
            epoch,
            version: version.to_string(),
            release: release.to_string(),
        }
    }

    pub fn parse_debian(value: &str) -> Self {
        let mut version = Self::parse(value);
        version.debian = true;
        version
    }
    pub fn compare_debian(a: &str, b: &str) -> std::cmp::Ordering {
        Self::parse_debian(a).cmp(&Self::parse_debian(b))
    }
    pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
        let va = Self::parse(a);
        let vb = Self::parse(b);
        va.cmp(&vb)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.debian
            .cmp(&other.debian)
            .then(self.epoch.cmp(&other.epoch))
            .then_with(|| {
                if self.debian {
                    debvercmp(&self.version, &other.version)
                } else {
                    rpmvercmp(&self.version, &other.version)
                }
            })
            .then_with(|| {
                if self.debian {
                    debvercmp(
                        if self.release.is_empty() {
                            "0"
                        } else {
                            &self.release
                        },
                        if other.release.is_empty() {
                            "0"
                        } else {
                            &other.release
                        },
                    )
                } else {
                    rpmvercmp(&self.release, &other.release)
                }
            })
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch > 0 && self.release.is_empty() {
            write!(f, "{}:{}", self.epoch, self.version)
        } else if self.epoch > 0 {
            write!(f, "{}:{}-{}", self.epoch, self.version, self.release)
        } else if self.release.is_empty() {
            write!(f, "{}", self.version)
        } else {
            write!(f, "{}-{}", self.version, self.release)
        }
    }
}

/// Strategy for choosing between versions during dependency resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VersionStrategy {
    /// Prefer packages from highest-priority repos (lowest priority number).
    /// This is the default and gives the most "stable" result.
    #[default]
    PreferStable,
    /// Prefer the highest version number regardless of repo priority.
    /// Useful when you want the latest features (bleeding edge).
    PreferNewest,
}

/// Debian's alternating non-digit and numeric segment ordering.
fn debvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn order(byte: Option<u8>) -> i32 {
        match byte {
            Some(b'~') => -1,
            None => 0,
            Some(value) if value.is_ascii_alphabetic() => value as i32,
            Some(value) if value.is_ascii_digit() => 0,
            Some(value) => value as i32 + 256,
        }
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while a.get(i).is_some_and(|c| !c.is_ascii_digit())
            || b.get(j).is_some_and(|c| !c.is_ascii_digit())
        {
            let compared = order(a.get(i).copied()).cmp(&order(b.get(j).copied()));
            if !compared.is_eq() {
                return compared;
            }
            if i < a.len() {
                i += 1;
            }
            if j < b.len() {
                j += 1;
            }
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let (ai, bj) = (i, j);
        while a.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        while b.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        let compared = (i - ai)
            .cmp(&(j - bj))
            .then_with(|| a[ai..i].cmp(&b[bj..j]));
        if !compared.is_eq() {
            return compared;
        }
    }
    std::cmp::Ordering::Equal
}

/// RPM version comparison algorithm.
pub fn rpmvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim();
    let b = b.trim();
    if a == b {
        return std::cmp::Ordering::Equal;
    }

    let (mut ai, mut bi) = (0usize, 0usize);
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();

    while ai < a_bytes.len() || bi < b_bytes.len() {
        if ai < a_bytes.len() && a_bytes[ai] == b'~' {
            if bi >= b_bytes.len() || b_bytes[bi] != b'~' {
                return std::cmp::Ordering::Less;
            }
            ai += 1;
            bi += 1;
            continue;
        }
        if bi < b_bytes.len() && b_bytes[bi] == b'~' {
            return std::cmp::Ordering::Greater;
        }

        if a_bytes.get(ai) == Some(&b'^') || b_bytes.get(bi) == Some(&b'^') {
            if ai == a_bytes.len() {
                return std::cmp::Ordering::Less;
            }
            if bi == b_bytes.len() {
                return std::cmp::Ordering::Greater;
            }
            if a_bytes.get(ai) != Some(&b'^') {
                return std::cmp::Ordering::Greater;
            }
            if b_bytes.get(bi) != Some(&b'^') {
                return std::cmp::Ordering::Less;
            }
            ai += 1;
            bi += 1;
            continue;
        }
        while ai < a_bytes.len()
            && !a_bytes[ai].is_ascii_alphanumeric()
            && !matches!(a_bytes[ai], b'~' | b'^')
        {
            ai += 1;
        }
        while bi < b_bytes.len()
            && !b_bytes[bi].is_ascii_alphanumeric()
            && !matches!(b_bytes[bi], b'~' | b'^')
        {
            bi += 1;
        }

        if a_bytes
            .get(ai)
            .is_some_and(|byte| matches!(byte, b'~' | b'^'))
            || b_bytes
                .get(bi)
                .is_some_and(|byte| matches!(byte, b'~' | b'^'))
        {
            continue;
        }
        if ai >= a_bytes.len() || bi >= b_bytes.len() {
            break;
        }

        if a_bytes[ai].is_ascii_digit() && b_bytes[bi].is_ascii_digit() {
            while ai + 1 < a_bytes.len() && a_bytes[ai] == b'0' && a_bytes[ai + 1].is_ascii_digit()
            {
                ai += 1;
            }
            while bi + 1 < b_bytes.len() && b_bytes[bi] == b'0' && b_bytes[bi + 1].is_ascii_digit()
            {
                bi += 1;
            }

            let anum_start = ai;
            while ai < a_bytes.len() && a_bytes[ai].is_ascii_digit() {
                ai += 1;
            }
            let anum = &a_bytes[anum_start..ai];

            let bnum_start = bi;
            while bi < b_bytes.len() && b_bytes[bi].is_ascii_digit() {
                bi += 1;
            }
            let bnum = &b_bytes[bnum_start..bi];

            match anum.len().cmp(&bnum.len()) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }
            for (&ac, &bc) in anum.iter().zip(bnum.iter()) {
                if ac != bc {
                    return ac.cmp(&bc);
                }
            }
            continue;
        }

        if a_bytes[ai].is_ascii_alphabetic() && b_bytes[bi].is_ascii_alphabetic() {
            let a_start = ai;
            while ai < a_bytes.len() && a_bytes[ai].is_ascii_alphabetic() {
                ai += 1;
            }
            let b_start = bi;
            while bi < b_bytes.len() && b_bytes[bi].is_ascii_alphabetic() {
                bi += 1;
            }
            match a_bytes[a_start..ai].cmp(&b_bytes[b_start..bi]) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }
            continue;
        }

        if a_bytes[ai].is_ascii_alphabetic() {
            return std::cmp::Ordering::Less;
        }
        if b_bytes[bi].is_ascii_alphabetic() {
            return std::cmp::Ordering::Greater;
        }

        ai += 1;
        bi += 1;
    }

    (a_bytes.len() - ai).cmp(&(b_bytes.len() - bi))
}

#[cfg(test)]
mod native_order_tests {
    use super::*;
    #[test]
    fn debian_and_rpm_native_ordering() {
        assert!(Version::compare_debian("1.0~rc1", "1.0").is_lt());
        assert!(Version::compare_debian("1.0+a", "1.0a").is_gt());
        assert!(Version::compare_debian("1.0-2", "1.0-10").is_lt());
        assert!(Version::compare_debian("2:1", "1:99").is_gt());
        assert_eq!(Version::parse_debian("1.0"), Version::parse_debian("1.0-0"));
        assert!(rpmvercmp("1.0^git1", "1.0").is_gt());
        assert!(rpmvercmp("1.0^git1", "1.0.1").is_lt());
        assert!(rpmvercmp("1a", "1.1").is_lt());
    }
}
