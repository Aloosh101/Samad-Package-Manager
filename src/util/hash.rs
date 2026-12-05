// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use sha2::Digest;
use std::io::Read;

pub fn hash_file(path: &str) -> Result<String, std::io::Error> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn hash_bytes(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub fn hash_dir(dir: &std::path::Path) -> Result<String, std::io::Error> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SPM directory identity v2\0");
    for entry in walkdir::WalkDir::new(dir).min_depth(1).sort_by_file_name() {
        let entry = entry.map_err(std::io::Error::other)?;
        let relative = entry
            .path()
            .strip_prefix(dir)
            .map_err(std::io::Error::other)?;
        let path = relative.as_os_str().as_bytes();
        let metadata = std::fs::symlink_metadata(entry.path())?;
        let kind = if metadata.is_file() {
            b'f'
        } else if metadata.is_dir() {
            b'd'
        } else if metadata.is_symlink() {
            b'l'
        } else {
            return Err(std::io::Error::other(
                "Special files are unsupported in content store",
            ));
        };
        hasher.update(&[kind]);
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path);
        hasher.update(&(metadata.mode() & 0o7777).to_le_bytes());
        if metadata.is_file() {
            hasher.update(&metadata.len().to_le_bytes());
            let mut file = std::fs::File::open(entry.path())?;
            let mut buffer = [0; 65536];
            loop {
                let size = file.read(&mut buffer)?;
                if size == 0 {
                    break;
                }
                hasher.update(&buffer[..size]);
            }
        } else if metadata.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            let bytes = target.as_os_str().as_bytes();
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Sha256;
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(hasher.finalize().as_slice())
}

pub fn sha256_reader(reader: &mut impl Read) -> Result<String, std::io::Error> {
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_identity_binds_modes_and_unambiguous_paths() {
        use std::os::unix::fs::PermissionsExt;
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        std::fs::write(a.path().join("a"), b"bc").unwrap();
        std::fs::write(b.path().join("ab"), b"c").unwrap();
        assert_ne!(hash_dir(a.path()).unwrap(), hash_dir(b.path()).unwrap());
        let before = hash_dir(a.path()).unwrap();
        std::fs::set_permissions(a.path().join("a"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        assert_ne!(before, hash_dir(a.path()).unwrap());
    }

    #[test]
    fn test_hash_bytes_known() {
        let hash = hash_bytes(b"hello world");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_hash_bytes_empty() {
        let hash = hash_bytes(b"");
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_hash_bytes_deterministic() {
        let a = hash_bytes(b"test data");
        let b = hash_bytes(b"test data");
        assert_eq!(a, b);
    }

    #[test]
    fn test_hash_bytes_different() {
        let a = hash_bytes(b"data1");
        let b = hash_bytes(b"data2");
        assert_ne!(a, b);
    }

    #[test]
    fn test_hash_file() {
        let dir = std::env::temp_dir().join("spm-hash-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.txt");
        std::fs::write(&path, b"hello file").unwrap();

        let hash = hash_file(path.to_str().unwrap()).unwrap();
        assert_eq!(hash.len(), 64);

        let expected = hash_bytes(b"hello file");
        assert_eq!(hash, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_hash_file_nonexistent() {
        let result = hash_file("/tmp/nonexistent-file-for-test-12345");
        assert!(result.is_err());
    }
}
