// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use crate::error::{SpmError, SpmResult};

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

pub async fn extract_deb(deb_data: &[u8], dest: &Path) -> SpmResult<()> {
    let data = deb_data.to_vec();
    tokio::task::spawn_blocking({
        let dest = dest.to_path_buf();
        move || extract_deb_sync(&data, &dest)
    })
    .await?
}

pub fn extract_deb_sync(deb_data: &[u8], dest: &Path) -> SpmResult<()> {
    extract_deb_mode(deb_data, dest, super::ExtractionMode::Host)
}

pub(crate) fn extract_deb_mode(deb_data: &[u8], dest: &Path, mode: super::ExtractionMode) -> SpmResult<()> {
    validate_deb(deb_data)?;

    let mut cursor = Cursor::new(deb_data);
    cursor.read_exact(&mut [0u8; 8]).unwrap();

    loop {
        let Some(entry) = read_ar_entry(&mut cursor)? else {
            break;
        };

        let name = normalize_ar_name(&entry.name);
        if name == "control.tar.xz" {
            extract_tar_xz(&entry.data, &dest.join("CONTROL"), super::ExtractionMode::Host)?;
        } else if name == "data.tar.xz" {
            extract_tar_xz(&entry.data, dest, mode)?;
        } else if name == "control.tar.gz" || name == "control.tar" {
            extract_tar_any(&entry.data, &dest.join("CONTROL"), super::ExtractionMode::Host)?;
        } else if name == "data.tar.gz" || name == "data.tar" {
            extract_tar_any(&entry.data, dest, mode)?;
        } else if name == "control.tar.zst" {
            extract_tar_zstd(&entry.data, &dest.join("CONTROL"), super::ExtractionMode::Host)?;
        } else if name == "data.tar.zst" {
            extract_tar_zstd(&entry.data, dest, mode)?;
        }
    }

    Ok(())
}

pub(crate) struct ArEntry {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
}

fn read_ar_entry(reader: &mut dyn Read) -> SpmResult<Option<ArEntry>> {
    let mut header = [0u8; 60];
    if reader.read(&mut header[..1])? == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut header[1..])
        .map_err(|_| SpmError::invalid_format("Truncated ar header"))?;
    if &header[58..] != b"`\n" {
        return Err(SpmError::invalid_format("Invalid ar header terminator"));
    }
    let name = std::str::from_utf8(&header[..16])
        .map_err(|_| SpmError::invalid_format("Invalid ar name"))?
        .trim()
        .to_owned();
    let size_text = std::str::from_utf8(&header[48..58])
        .map_err(|_| SpmError::invalid_format("Invalid ar size"))?
        .trim();
    if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SpmError::invalid_format("Invalid ar size"));
    }
    let size: usize = size_text
        .parse()
        .map_err(|_| SpmError::invalid_format("Invalid ar size"))?;
    // Read through a bounded reader before allocation, so forged sizes cannot request enormous buffers.
    let mut data = Vec::new();
    reader.take(size as u64).read_to_end(&mut data)?;
    if data.len() != size {
        return Err(SpmError::invalid_format("Truncated ar member"));
    }
    if size % 2 == 1 {
        let mut pad = [0];
        reader.read_exact(&mut pad)?;
        if pad != [b'\n'] {
            return Err(SpmError::invalid_format("Invalid ar padding"));
        }
    }
    Ok(Some(ArEntry { name, data }))
}

pub(crate) fn validate_deb(data: &[u8]) -> SpmResult<()> {
    if !data.starts_with(AR_MAGIC) {
        return Err(SpmError::invalid_format("Invalid .deb file: bad ar magic"));
    }
    let mut reader = Cursor::new(&data[8..]);
    let mut members = Vec::new();
    while let Some(entry) = read_ar_entry(&mut reader)? {
        members.push(entry);
    }
    if members.len() < 3
        || normalize_ar_name(&members[0].name) != "debian-binary"
        || members[0].data != b"2.0\n"
    {
        return Err(SpmError::invalid_format(
            "Missing or invalid debian-binary member",
        ));
    }
    let supported = |name: &str, prefix: &str| {
        [".tar", ".tar.gz", ".tar.xz", ".tar.zst"]
            .iter()
            .any(|suffix| name == format!("{prefix}{suffix}"))
    };
    if !supported(normalize_ar_name(&members[1].name), "control")
        || !supported(normalize_ar_name(&members[2].name), "data")
    {
        return Err(SpmError::invalid_format(
            "Missing or unsupported DEB control/data member",
        ));
    }
    for entry in &members[1..3] {
        let name = normalize_ar_name(&entry.name);
        let valid = if name.ends_with(".xz") {
            entry.data.starts_with(b"\xfd7zXZ\0")
        } else if name.ends_with(".gz") {
            entry.data.starts_with(&[0x1f, 0x8b])
        } else if name.ends_with(".zst") {
            entry.data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        } else {
            true
        };
        if !valid {
            return Err(SpmError::invalid_format(
                "DEB member compression does not match name",
            ));
        }
    }
    if members[3..].iter().any(|entry| {
        let name = normalize_ar_name(&entry.name);
        name == "debian-binary" || name.starts_with("control.tar") || name.starts_with("data.tar")
    }) {
        return Err(SpmError::invalid_format("Duplicate DEB member"));
    }
    Ok(())
}

fn normalize_ar_name(name: &str) -> &str {
    if let Some(end) = name.find('/') {
        name[..end].trim()
    } else {
        name.trim()
    }
}

fn resolve_safe(entry_parent: &Path, link_target: &Path) -> PathBuf {
    use std::path::Component;
    let mut components: Vec<Component> = entry_parent.components().collect();
    for c in link_target.components() {
        match c {
            Component::ParentDir => {
                components.pop();
            }
            Component::Normal(_) => {
                components.push(c);
            }
            _ => {}
        }
    }
    components.iter().collect()
}

pub(crate) fn extract_safe<R: Read>(archive: &mut tar::Archive<R>, dest: &Path) -> SpmResult<()> {
    extract_safe_mode(archive, dest, super::ExtractionMode::Host)
}

pub(crate) fn extract_safe_mode<R: Read>(archive: &mut tar::Archive<R>, dest: &Path, mode: super::ExtractionMode) -> SpmResult<()> {
    let mut managed_links = Vec::new();
    fs::create_dir_all(dest)
        .map_err(|e| SpmError::other(format!("Failed to create dest dir {:?}: {e}", dest)))?;
    let mut total_size = 0u64;
    let mut entries = 0usize;
    for entry in archive
        .entries()
        .map_err(|e| SpmError::compression(format!("Failed to read tar entries: {e}")))?
    {
        let mut entry =
            entry.map_err(|e| SpmError::compression(format!("Failed to read tar entry: {e}")))?;
        entries += 1;
        total_size = total_size
            .checked_add(entry.size())
            .ok_or_else(|| SpmError::invalid_format("Archive size overflow"))?;
        if total_size > super::MAX_EXPANDED_BYTES || entries > 100_000 {
            return Err(SpmError::invalid_format("Archive exceeds resource limits"));
        }
        let entry_path = entry
            .path()
            .map_err(|e| SpmError::compression(format!("Failed to get tar entry path: {e}")))?;
        let path = entry_path.to_path_buf();

        super::rpm::safe_path(dest, &path)?;

        // Reject entries with parent-dir traversal components in path
        if path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(SpmError::invalid_format(format!(
                "Path traversal in tar entry: {}",
                path.display()
            )));
        }

        // Reject absolute paths (would overwrite system files)
        if path.is_absolute() {
            return Err(SpmError::invalid_format(format!(
                "Absolute path in tar entry: {}",
                path.display()
            )));
        }

        if mode == super::ExtractionMode::Managed && entry.header().entry_type().is_symlink() {
            let link = entry.link_name()?.ok_or_else(|| SpmError::invalid_format("Missing managed symlink target"))?.into_owned();
            super::virtual_link_target(&path, &link)?;
            managed_links.push((path, link));
            continue;
        }

        let kind = entry.header().entry_type();
        if !kind.is_file() && !kind.is_dir() && !kind.is_symlink() && !kind.is_hard_link() {
            return Err(SpmError::invalid_format("Unsupported special file in tar payload"));
        }

        // Check symlink targets for escape attempts
        let link_target = entry
            .link_name()
            .map_err(|e| SpmError::compression(format!("Failed to read link name: {e}")))?;
        if let Some(link) = link_target {
            if link.is_absolute() {
                return Err(SpmError::invalid_format(format!(
                    "Absolute symlink target in tar entry: {} -> {}",
                    path.display(),
                    link.display()
                )));
            }
            let joined = dest.join(&path);
            let entry_parent = if entry.header().entry_type().is_hard_link() {
                dest
            } else {
                joined.parent().unwrap_or(dest)
            };
            let resolved = resolve_safe(entry_parent, &link);
            if !resolved.starts_with(dest) {
                return Err(SpmError::invalid_format(format!(
                    "Symlink escapes destination: {} -> {} (resolves to {})",
                    path.display(),
                    link.display(),
                    resolved.display()
                )));
            }
        }

        entry.unpack_in(dest).map_err(|e| {
            SpmError::compression(format!("Failed to unpack tar entry {:?}: {e}", path))
        })?;
    }
    // No archive file write can traverse one of these links: publication happens
    // only after the archive stream and all ordinary entries have been checked.
    for (path, link) in managed_links {
        let target = super::rpm::safe_path(dest, &path)?;
        if let Some(parent) = target.parent() { fs::create_dir_all(parent)?; }
        std::os::unix::fs::symlink(link, target)?;
    }
    Ok(())
}

fn validate_tar(data: &[u8]) -> SpmResult<()> {
    if data.len() < 1024
        || !data.len().is_multiple_of(512)
        || data[data.len() - 1024..].iter().any(|&b| b != 0)
    {
        return Err(SpmError::invalid_format(
            "Truncated tar archive or missing end markers",
        ));
    }
    Ok(())
}

fn extract_tar_xz(data: &[u8], dest: &Path, mode: super::ExtractionMode) -> SpmResult<()> {
    let mut decoder = xz2::read::XzDecoder::new(data);
    let decompressed = super::read_bounded(&mut decoder, super::MAX_EXPANDED_BYTES)?;
    validate_tar(&decompressed)?;
    let mut archive = tar::Archive::new(&decompressed[..]);
    extract_safe_mode(&mut archive, dest, mode)
}

fn extract_tar_any(data: &[u8], dest: &Path, mode: super::ExtractionMode) -> SpmResult<()> {
    if data.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = flate2::read::GzDecoder::new(data);
        let decompressed = super::read_bounded(&mut decoder, super::MAX_EXPANDED_BYTES)?;
        validate_tar(&decompressed)?;
        let mut archive = tar::Archive::new(&decompressed[..]);
        extract_safe_mode(&mut archive, dest, mode)
    } else {
        if data.len() as u64 > super::MAX_EXPANDED_BYTES {
            return Err(SpmError::invalid_format("Archive exceeds resource limit"));
        }
        validate_tar(data)?;
        let mut archive = tar::Archive::new(data);
        extract_safe_mode(&mut archive, dest, mode)
    }
}

fn extract_tar_zstd(data: &[u8], dest: &Path, mode: super::ExtractionMode) -> SpmResult<()> {
    let mut decoder = zstd::Decoder::new(data)
        .map_err(|e| SpmError::compression(format!("Failed to create zstd decoder: {e}")))?;
    let decompressed = super::read_bounded(&mut decoder, super::MAX_EXPANDED_BYTES)?;
    validate_tar(&decompressed)?;
    let mut archive = tar::Archive::new(&decompressed[..]);
    extract_safe_mode(&mut archive, dest, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn build_test_ar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut archive = Vec::new();
        archive.extend_from_slice(b"!<arch>\n");
        for (name, data) in files {
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                "0",
                "0",
                "0",
                "100644",
                data.len()
            );
            assert_eq!(header.len(), 60, "AR header must be exactly 60 bytes");
            archive.extend_from_slice(header.as_bytes());
            archive.extend_from_slice(data);
            if data.len() % 2 == 1 {
                archive.push(b'\n');
            }
        }
        archive
    }

    fn build_tar_xz(data: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut builder = tar::Builder::new(Vec::new());
        for (name, content) in data {
            let mut header = tar::Header::new_gnu();
            header.set_path(name).unwrap();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, *content).unwrap();
        }
        builder.finish().unwrap();
        let raw_tar = builder.into_inner().unwrap();

        let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 6);
        encoder.write_all(&raw_tar).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn rejects_incomplete_and_malformed_deb() {
        let dir = tempfile::tempdir().unwrap();
        for data in [
            b"!<arch>\n".to_vec(),
            b"!<arch>\npartial".to_vec(),
            build_test_ar(&[("debian-binary", b"2.0\n")]),
        ] {
            assert!(extract_deb_sync(&data, dir.path()).is_err());
        }
        let mut data = build_test_ar(&[("debian-binary", b"2.0\n")]);
        data[66] = b'x';
        assert!(extract_deb_sync(&data, dir.path()).is_err());
    }

    #[test]
    fn test_extract_deb_invalid_magic() {
        let result = extract_deb_sync(b"invalid", Path::new("/tmp"));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("bad ar magic"));
    }

    #[test]
    fn test_extract_deb_empty_archive() {
        let dir = tempfile::tempdir().unwrap();
        let ar = build_test_ar(&[]);
        let result = extract_deb_sync(&ar, dir.path());
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_deb_with_control() {
        let dir = tempfile::tempdir().unwrap();
        let control_data = b"Package: test-pkg\nVersion: 1.0\n";
        let control_tar_xz = build_tar_xz(&[("control", &control_data[..])]);
        let empty = build_tar_xz(&[]);
        let ar = build_test_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", &control_tar_xz),
            ("data.tar.xz", &empty),
        ]);

        extract_deb_sync(&ar, dir.path()).unwrap();

        let control_path = dir.path().join("CONTROL").join("control");
        assert!(control_path.exists());
        let content = fs::read_to_string(control_path).unwrap();
        assert!(content.contains("Package: test-pkg"));
    }

    #[test]
    fn test_extract_deb_with_data() {
        let dir = tempfile::tempdir().unwrap();
        let data_tar_xz = build_tar_xz(&[("usr/bin/hello", b"#!/bin/sh\necho hello")]);
        let empty = build_tar_xz(&[]);
        let ar = build_test_ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", &empty),
            ("data.tar.xz", &data_tar_xz),
        ]);

        extract_deb_sync(&ar, dir.path()).unwrap();

        let extracted = dir.path().join("usr/bin/hello");
        assert!(extracted.exists());
        let content = fs::read_to_string(extracted).unwrap();
        assert_eq!(content, "#!/bin/sh\necho hello");
    }
}
