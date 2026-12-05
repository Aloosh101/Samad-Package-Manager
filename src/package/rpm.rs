// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;

use crate::error::{SpmError, SpmResult};
use crate::types::{Dependency, DependencySource, Package, PackageFormat};

pub fn extract_rpm(path: &str, target: &str) -> SpmResult<()> {
    crate::package::extract::rpm::extract_rpm_sync(&fs::read(path)?, std::path::Path::new(target))
}

pub fn parse_rpm_header(path: &str) -> SpmResult<Package> {
    let data = fs::read(path)?;
    let range = crate::package::extract::rpm::main_header(&data)?;
    let hdr_data = &data[range];
    let mut pkg = Package {
        name: String::new(),
        version: String::new(),
        architecture: String::new(),
        maintainer: String::new(),
        description: String::new(),
        dependencies: Vec::new(),
        conflicts: Vec::new(),
        provides: Vec::new(),
        recommends: Vec::new(),
        install_size: 0,
        format: PackageFormat::Rpm,
        source_repo: Some(path.to_string()),
    };

    let nindex = u32::from_be_bytes([hdr_data[8], hdr_data[9], hdr_data[10], hdr_data[11]]);
    let store_offset = 16 + (nindex as usize) * 16;

    let mut offset = 16usize;
    let mut tags: Vec<(i32, i32, i32, i32)> = Vec::new();
    for _ in 0..nindex {
        if offset + 16 > hdr_data.len() {
            break;
        }
        let tag = i32::from_be_bytes([
            hdr_data[offset],
            hdr_data[offset + 1],
            hdr_data[offset + 2],
            hdr_data[offset + 3],
        ]);
        let ty = i32::from_be_bytes([
            hdr_data[offset + 4],
            hdr_data[offset + 5],
            hdr_data[offset + 6],
            hdr_data[offset + 7],
        ]);
        let val_offset = i32::from_be_bytes([
            hdr_data[offset + 8],
            hdr_data[offset + 9],
            hdr_data[offset + 10],
            hdr_data[offset + 11],
        ]);
        let count = i32::from_be_bytes([
            hdr_data[offset + 12],
            hdr_data[offset + 13],
            hdr_data[offset + 14],
            hdr_data[offset + 15],
        ]);
        offset += 16;

        if val_offset < 0 || count < 0 || val_offset as usize >= hdr_data.len() - store_offset {
            return Err(SpmError::invalid_format("Invalid RPM tag bounds"));
        }
        let value = &hdr_data[store_offset + val_offset as usize..];
        let width = match ty {
            1 | 2 | 7 => Some(1),
            3 => Some(2),
            4 => Some(4),
            5 => Some(8),
            6 | 8 | 9 => None,
            _ => return Err(SpmError::invalid_format("Invalid RPM tag type")),
        };
        if let Some(width) = width {
            if (count as usize)
                .checked_mul(width)
                .is_none_or(|size| size > value.len())
            {
                return Err(SpmError::invalid_format("Truncated RPM tag value"));
            }
        } else if value.iter().filter(|&&b| b == 0).count() < count as usize {
            return Err(SpmError::invalid_format("Unterminated RPM string"));
        }
        tags.push((tag, ty, val_offset, count));
    }

    let read_string_at = |store_off: i32| -> String {
        let start = store_offset + store_off as usize;
        if start >= hdr_data.len() {
            return String::new();
        }
        let end = hdr_data[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|pos| start + pos)
            .unwrap_or(hdr_data.len());
        String::from_utf8_lossy(&hdr_data[start..end]).to_string()
    };

    let mut rpm_version = String::new();
    let mut rpm_release = String::new();
    let mut rpm_epoch: Option<i32> = None;

    for &(tag, ty, val_offset, count) in &tags {
        match tag {
            1000 if ty == 6 => pkg.name = read_string_at(val_offset),
            1001 if ty == 6 => rpm_version = read_string_at(val_offset),
            1002 if ty == 6 => rpm_release = read_string_at(val_offset),
            1003 if ty == 4 && count >= 1 => {
                let pos = store_offset + val_offset as usize;
                if pos + 4 <= hdr_data.len() {
                    rpm_epoch = Some(i32::from_be_bytes([
                        hdr_data[pos],
                        hdr_data[pos + 1],
                        hdr_data[pos + 2],
                        hdr_data[pos + 3],
                    ]));
                }
            }
            1004 if ty == 6 || ty == 8 || ty == 9 => {
                pkg.description = read_string_at(val_offset);
            }
            1005 if ty == 6 || ty == 8 || ty == 9 => {
                let s = read_string_at(val_offset);
                if !s.is_empty() {
                    pkg.description = s;
                }
            }
            1007 if ty == 6 => pkg.maintainer = read_string_at(val_offset),
            1022 if ty == 6 => pkg.architecture = read_string_at(val_offset),
            1009 if ty == 4 && count > 0 => {
                let pos = store_offset + val_offset as usize;
                if pos + 4 <= hdr_data.len() {
                    pkg.install_size = u32::from_be_bytes([
                        hdr_data[pos],
                        hdr_data[pos + 1],
                        hdr_data[pos + 2],
                        hdr_data[pos + 3],
                    ]) as u64;
                }
            }
            _ => {}
        }
    }

    let strings = |tag_id: i32| -> SpmResult<Vec<String>> {
        let Some(&(_, ty, offset, count)) = tags.iter().find(|(tag, _, _, _)| *tag == tag_id) else { return Ok(Vec::new()); };
        if !matches!(ty, 8 | 9) { return Err(SpmError::invalid_format("RPM dependency names/versions must be string arrays")); }
        let mut position = store_offset + offset as usize;
        let mut values = Vec::new();
        for _ in 0..count {
            let end = hdr_data[position..].iter().position(|&b| b == 0).map(|n| n + position).ok_or_else(|| SpmError::invalid_format("Unterminated RPM dependency"))?;
            values.push(std::str::from_utf8(&hdr_data[position..end]).map_err(|_| SpmError::invalid_format("Invalid RPM dependency UTF-8"))?.to_owned());
            position = end + 1;
        }
        Ok(values)
    };
    let dependency_array = |names_tag: i32, versions_tag: i32, flags_tag: i32| -> SpmResult<Vec<(String, String)>> {
        let names = strings(names_tag)?;
        let versions = strings(versions_tag)?;
        let flags = tags.iter().find(|(tag, _, _, _)| *tag == flags_tag);
        if (!versions.is_empty() && versions.len() != names.len()) || flags.is_some_and(|(_, ty, _, count)| *ty != 4 || *count as usize != names.len()) {
            return Err(SpmError::invalid_format("Mismatched RPM dependency array lengths"));
        }
        let mut dependencies = Vec::new();
        for (index, name) in names.into_iter().enumerate() {
            if name.is_empty() || name.chars().any(char::is_control) { return Err(SpmError::invalid_format("Invalid RPM dependency name")); }
            let flag = flags.map(|(_, _, offset, _)| {
                let pos = store_offset + *offset as usize + index * 4;
                u32::from_be_bytes(hdr_data[pos..pos+4].try_into().unwrap())
            }).unwrap_or(0);
            let op = match flag & 0x0e { 0 => "", 2 => "<", 4 => ">", 8 => "=", 10 => "<=", 12 => ">=", _ => return Err(SpmError::invalid_format("Unsupported RPM dependency relation")) };
            let version = versions.get(index).map(String::as_str).unwrap_or("");
            if !op.is_empty() && version.is_empty() { return Err(SpmError::invalid_format("RPM dependency relation lacks an EVR")); }
            dependencies.push((name, if op.is_empty() { String::new() } else { format!("{op} {version}") }));
        }
        Ok(dependencies)
    };
    pkg.dependencies = dependency_array(1049, 1050, 1048)?.into_iter().map(|(name, version)| Dependency {
        name, version, source: DependencySource::Spm, format: Some(PackageFormat::Rpm),
    }).collect();
    pkg.provides = dependency_array(1047, 1113, 1112)?.into_iter().map(|(name, version)| if version.is_empty() { name } else { format!("{name} ({version})") }).collect();
    pkg.conflicts = dependency_array(1054, 1055, 1053)?.into_iter().map(|(name, version)| if version.is_empty() { name } else { format!("{name} ({version})") }).collect();

    // Combine epoch:version-release into version string
    let evr = match (rpm_epoch.filter(|epoch| *epoch != 0), rpm_release.as_str()) {
        (Some(e), rel) if !rel.is_empty() => format!("{}:{}-{}", e, rpm_version, rel),
        (Some(e), _) => format!("{}:{}", e, rpm_version),
        (None, rel) if !rel.is_empty() => format!("{}-{}", rpm_version, rel),
        (None, _) => rpm_version,
    };
    pkg.version = evr;

    Ok(pkg)
}
