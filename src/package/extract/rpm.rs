// SPDX-License-Identifier: GPL-3.0-or-later
use crate::error::{SpmError, SpmResult};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
const RPM_MAGIC: &[u8; 4] = b"\xed\xab\xee\xdb";
fn invalid(message: &str) -> SpmError {
    SpmError::invalid_format(message)
}
pub async fn extract_rpm(data: &[u8], dest: &Path) -> SpmResult<()> {
    let data = data.to_vec();
    let dest = dest.to_path_buf();
    tokio::task::spawn_blocking(move || extract_rpm_sync(&data, &dest)).await?
}
pub fn extract_rpm_sync(data: &[u8], dest: &Path) -> SpmResult<()> {
    extract_rpm_mode(data, dest, super::ExtractionMode::Host)
}
pub(crate) fn extract_rpm_mode(data: &[u8], dest: &Path, mode: super::ExtractionMode) -> SpmResult<()> {
    decompress_cpio_mode(extract_payload(data)?, dest, mode)
}
pub(crate) fn header_range(data: &[u8], offset: usize) -> SpmResult<std::ops::Range<usize>> {
    let header = data
        .get(offset..)
        .and_then(|s| s.get(..16))
        .ok_or_else(|| invalid("Truncated RPM header"))?;
    if header[..8] != [0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0] {
        return Err(invalid("Invalid RPM header magic/version"));
    }
    let count = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
    let size = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    if count > 65536 || size > 4 * 1024 * 1024 {
        return Err(invalid("RPM header too large"));
    }
    let end = offset
        .checked_add(16 + count * 16 + size)
        .filter(|&n| n <= data.len())
        .ok_or_else(|| invalid("Truncated RPM index/store"))?;
    Ok(offset..end)
}
pub(crate) fn main_header(data: &[u8]) -> SpmResult<std::ops::Range<usize>> {
    if data.len() < 96 || &data[..4] != RPM_MAGIC {
        return Err(invalid("Invalid .rpm file: bad magic or truncated lead"));
    }
    let signature = header_range(data, 96)?;
    header_range(data, (signature.end + 7) & !7)
}
fn extract_payload(data: &[u8]) -> SpmResult<&[u8]> {
    let header = main_header(data)?;
    let payload = &data[header.end..];
    if payload.is_empty() {
        return Err(invalid("Missing RPM payload"));
    }
    Ok(payload)
}
pub(crate) fn safe_path(root: &Path, relative: &Path) -> SpmResult<std::path::PathBuf> {
    if relative.is_absolute()
        || relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(invalid("Unsafe CPIO path"));
    }
    let mut result = root.to_path_buf();
    if fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(invalid("Symlink extraction root"));
    }
    for part in relative.components() {
        if let Component::Normal(part) = part {
            result.push(part);
            if fs::symlink_metadata(&result)
                .is_ok_and(|m| m.file_type().is_symlink() || m.nlink() > 1 && m.is_file())
            {
                return Err(invalid("Link in CPIO extraction path"));
            }
        }
    }
    Ok(result)
}
#[cfg(test)]
fn decompress_cpio(data: &[u8], target: &Path) -> SpmResult<()> {
    decompress_cpio_mode(data, target, super::ExtractionMode::Host)
}
fn decompress_cpio_mode(data: &[u8], target: &Path, extraction: super::ExtractionMode) -> SpmResult<()> {
    let mut managed_links = Vec::new();
    let mut out = Vec::new();
    if data.starts_with(&[0x1f, 0x8b]) {
        out = super::read_bounded(
            flate2::read::GzDecoder::new(data),
            super::MAX_EXPANDED_BYTES,
        )?;
    } else if data.starts_with(b"\xfd7zXZ\0") {
        out = super::read_bounded(xz2::read::XzDecoder::new(data), super::MAX_EXPANDED_BYTES)?;
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        out = super::read_bounded(zstd::Decoder::new(data)?, super::MAX_EXPANDED_BYTES)?;
    } else if data.starts_with(b"070701") || data.starts_with(b"070702") {
        if data.len() as u64 > super::MAX_EXPANDED_BYTES {
            return Err(invalid("Archive exceeds resource limit"));
        }
        out.extend_from_slice(data);
    } else {
        return Err(invalid(
            "Unsupported RPM payload compression or CPIO format",
        ));
    }
    fs::create_dir_all(target)?;
    let mut offset = 0usize;
    loop {
        let header = out
            .get(offset..)
            .and_then(|s| s.get(..110))
            .ok_or_else(|| invalid("Truncated CPIO header or missing trailer"))?;
        if &header[..6] != b"070701" && &header[..6] != b"070702" {
            return Err(invalid("Invalid CPIO magic"));
        }
        let mut fields = [0u32; 13];
        for (index, field) in fields.iter_mut().enumerate() {
            *field = std::str::from_utf8(&header[6 + index * 8..14 + index * 8])
                .ok()
                .and_then(|s| {
                    if s.bytes().all(|b| b.is_ascii_hexdigit()) {
                        u32::from_str_radix(s, 16).ok()
                    } else {
                        None
                    }
                })
                .ok_or_else(|| invalid("Invalid CPIO ASCII hexadecimal field"))?;
        }
        let mode = fields[1];
        let size = fields[6] as usize;
        let namesize = fields[11] as usize;
        if namesize == 0 {
            return Err(invalid("Empty CPIO name"));
        }
        let name_start = offset + 110;
        let name_end = name_start
            .checked_add(namesize)
            .filter(|&n| n <= out.len())
            .ok_or_else(|| invalid("Truncated CPIO name"))?;
        let name_bytes = &out[name_start..name_end];
        if name_bytes.last() != Some(&0) || name_bytes[..namesize - 1].contains(&0) {
            return Err(invalid("Invalid CPIO name termination"));
        }
        let name = std::str::from_utf8(&name_bytes[..namesize - 1])
            .map_err(|_| invalid("Invalid CPIO filename"))?;
        let start = (name_end + 3) & !3;
        let end = start
            .checked_add(size)
            .filter(|&n| n <= out.len())
            .ok_or_else(|| invalid("Truncated CPIO contents"))?;
        let contents = &out[start..end];
        offset = (end + 3) & !3;
        if offset > out.len() {
            return Err(invalid("Truncated CPIO padding"));
        }
        if &header[..6] == b"070702"
            && contents
                .iter()
                .fold(0u32, |sum, &b| sum.wrapping_add(u32::from(b)))
                != fields[12]
        {
            return Err(invalid("CPIO checksum mismatch"));
        }
        if name == "TRAILER!!!" {
            if size != 0 || out[offset..].iter().any(|&b| b != 0) {
                return Err(invalid("Invalid CPIO trailer"));
            }
            for (name, link) in managed_links {
                let path = safe_path(target, Path::new(&name))?;
                if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
                std::os::unix::fs::symlink(link, path)?;
            }
            return Ok(());
        }
        let path = safe_path(target, Path::new(name))?;
        match mode & 0o170000 {
            0o040000 if size == 0 => {
                fs::create_dir_all(&path)?;
            }
            0o100000 if fields[4] == 1 => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)?;
                file.write_all(contents)?;
                file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
            }
            0o120000 => {
                let link =
                    std::str::from_utf8(contents).map_err(|_| invalid("Invalid CPIO symlink"))?;
                if extraction == super::ExtractionMode::Managed {
                    super::virtual_link_target(Path::new(name), Path::new(link))?;
                    managed_links.push((name.to_owned(), link.to_owned()));
                    continue;
                }
                if link.is_empty() || link.as_bytes().contains(&0) || Path::new(link).is_absolute()
                {
                    return Err(invalid("Unsafe CPIO symlink"));
                }
                let mut depth = Path::new(name).parent().map_or(0, |p| {
                    p.components()
                        .filter(|c| matches!(c, Component::Normal(_)))
                        .count()
                });
                for c in Path::new(link).components() {
                    match c {
                        Component::ParentDir => {
                            depth = depth
                                .checked_sub(1)
                                .ok_or_else(|| invalid("Escaping CPIO symlink"))?;
                        }
                        Component::Normal(_) => depth += 1,
                        _ => {}
                    }
                }
                let mut resolved = Path::new(name)
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf();
                for part in Path::new(link).components() {
                    match part {
                        Component::ParentDir => {
                            resolved.pop();
                        }
                        Component::Normal(part) => resolved.push(part),
                        _ => {}
                    }
                }
                safe_path(target, &resolved)?;
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                std::os::unix::fs::symlink(link, path)?;
            }
            _ => return Err(invalid("Unsupported CPIO type or hardlink")),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn entry(name: &str, data: &[u8], mode: u32, links: u32) -> Vec<u8> {
        let fields = [
            1,
            mode,
            0,
            0,
            links,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ];
        let mut out = b"070701".to_vec();
        for value in fields {
            out.extend(format!("{value:08x}").bytes());
        }
        out.extend(name.bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }
    fn archive(name: &str, data: &[u8], mode: u32, links: u32) -> Vec<u8> {
        let mut out = entry(name, data, mode, links);
        out.extend(entry("TRAILER!!!", b"", 0, 1));
        out
    }
    #[test]
    fn actual_newc_extracts_empty_and_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        decompress_cpio(&archive("file", b"hello", 0o100755, 1), dir.path()).unwrap();
        assert_eq!(std::fs::read(dir.path().join("file")).unwrap(), b"hello");
        decompress_cpio(&archive("empty", b"", 0o100644, 1), dir.path()).unwrap();
        assert!(dir.path().join("empty").is_file());
    }
    #[test]
    fn rejects_invalid_truncated_and_escaping_entries() {
        let dir = tempfile::tempdir().unwrap();
        for data in [
            b"".to_vec(),
            b"garbage".to_vec(),
            entry("file", b"hello", 0o100644, 1),
            archive("../escape", b"x", 0o100644, 1),
            archive("/escape", b"x", 0o100644, 1),
            archive("link", b"../../escape", 0o120777, 1),
            archive("hard", b"", 0o100644, 2),
        ] {
            assert!(decompress_cpio(&data, dir.path()).is_err());
        }
    }
    #[test]
    fn rejects_existing_symlink_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        assert!(decompress_cpio(&archive("link/file", b"x", 0o100644, 1), dir.path()).is_err());
        assert!(!outside.path().join("file").exists());
    }
    #[test]
    fn compressed_truncation_and_safe_symlinks() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&archive("gzip", b"x", 0o100644, 1))
            .unwrap();
        let mut compressed = encoder.finish().unwrap();
        compressed.truncate(compressed.len() - 4);
        assert!(decompress_cpio(&compressed, dir.path()).is_err());
        decompress_cpio(&archive("link", b"file", 0o120777, 1), dir.path()).unwrap();
        assert_eq!(
            std::fs::read_link(dir.path().join("link")).unwrap(),
            Path::new("file")
        );
    }

    #[test]
    fn rpm_header_bounds_and_signature_alignment() {
        let mut data = vec![0; 96];
        data[..4].copy_from_slice(RPM_MAGIC);
        let mut header = vec![0; 16];
        header[..4].copy_from_slice(&[0x8e, 0xad, 0xe8, 1]);
        header[15] = 1;
        data.extend(&header);
        data.push(0);
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        data.extend(&header);
        data.push(0);
        data.extend(b"070701");
        assert_eq!(extract_payload(&data).unwrap(), b"070701");
        data[108..112].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(extract_payload(&data).is_err());
    }
}
