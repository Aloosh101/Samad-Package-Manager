// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

pub mod deb;
pub mod rpm;

pub use deb::extract_deb;
pub use rpm::extract_rpm;

/// Fixed upper bound on one expanded archive stream (payload/control/metadata).
pub const MAX_EXPANDED_BYTES: u64 = 512 * 1024 * 1024;
pub fn read_bounded(reader: impl std::io::Read, limit: u64) -> crate::error::SpmResult<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(crate::error::SpmError::invalid_format(
            "Expanded archive exceeds resource limit",
        ));
    }
    Ok(bytes)
}
#[cfg(test)]
mod bounded_tests {
    #[test]
    fn rejects_expansion_past_limit() {
        assert!(super::read_bounded(&b"12345"[..], 4).is_err());
        assert_eq!(super::read_bounded(&b"1234"[..], 4).unwrap(), b"1234");
    }
}

/// Managed extraction preserves absolute symlink data without ever following it
/// on the host. It must only be consumed by the managed virtual-root pipeline.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtractionMode { Host, Managed }

pub(crate) fn virtual_link_target(path: &std::path::Path, link: &std::path::Path) -> crate::error::SpmResult<std::path::PathBuf> {
    use std::path::{Component, Path, PathBuf};
    if link.as_os_str().is_empty() { return Err(crate::error::SpmError::invalid_format("Empty managed symlink")); }
    let mut parts = if link.is_absolute() { PathBuf::new() } else { path.parent().unwrap_or(Path::new("")).to_path_buf() };
    for part in link.components() {
        match part {
            Component::RootDir | Component::CurDir => {},
            Component::Normal(name) => parts.push(name),
            Component::ParentDir if parts.pop() => {},
            _ => return Err(crate::error::SpmError::invalid_format("Managed symlink escapes its virtual root")),
        }
    }
    Ok(parts)
}
