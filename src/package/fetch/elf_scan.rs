// SPDX-License-Identifier: GPL-3.0-or-later
use crate::error::{SpmError, SpmResult};
use crate::integration::elf::{self, ElfMetadata};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Parse all ELF files. Walk, read, and parse failures are fatal.
pub fn scan_elf_metadata(base: &Path) -> SpmResult<Vec<(PathBuf, ElfMetadata)>> {
    if !base.is_dir() {
        return Err(SpmError::invalid_format("ELF scan root is not a directory"));
    }
    let mut binaries = Vec::new();
    for entry in walkdir::WalkDir::new(base).min_depth(1) {
        let entry =
            entry.map_err(|e| SpmError::other(format!("ELF directory scan failed: {e}")))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let mut file = std::fs::File::open(entry.path())?;
        let mut magic = [0; 4];
        let mut read = 0;
        while read < magic.len() {
            let count = file.read(&mut magic[read..])?;
            if count == 0 {
                break;
            }
            read += count;
        }
        if &magic == b"\x7fELF" {
            binaries.push((entry.path().to_path_buf(), elf::inspect_elf(entry.path())?));
        }
    }
    binaries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(binaries)
}
pub fn scan_elf_needed(extracted_dir: &str) -> SpmResult<Vec<String>> {
    Ok(scan_elf_metadata(Path::new(extracted_dir))?
        .into_iter()
        .flat_map(|(_, meta)| meta.needed)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}
pub fn package_provides_elf(extracted_dir: &str, soname: &str) -> SpmResult<bool> {
    Ok(scan_elf_metadata(Path::new(extracted_dir))?
        .iter()
        .any(|(_, meta)| meta.soname.as_deref() == Some(soname)))
}
pub fn missing_elf_needed(extracted_dir: &str, needed: &[String]) -> SpmResult<Vec<String>> {
    let binaries = scan_elf_metadata(Path::new(extracted_dir))?;
    let mut missing = Vec::new();
    for soname in needed {
        let consumers: Vec<_> = binaries
            .iter()
            .filter(|(_, meta)| meta.needed.contains(soname))
            .collect();
        let providers: Vec<_> = binaries
            .iter()
            .filter(|(_, meta)| meta.soname.as_deref() == Some(soname))
            .collect();
        if consumers.is_empty()
            || consumers.iter().any(|(_, consumer)| {
                !providers.iter().any(|(_, provider)| {
                    elf::validate_compatibility(consumer, soname, provider).is_ok()
                })
            })
        {
            missing.push(soname.clone());
        }
    }
    Ok(missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filenames_do_not_supply_sonames() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("libfoo.so.6"), b"dummy").unwrap();
        assert!(!package_provides_elf(dir.path().to_str().unwrap(), "libfoo.so.6").unwrap());
        assert!(!package_provides_elf(dir.path().to_str().unwrap(), "libfoo.so").unwrap());
    }
    #[test]
    fn malformed_elf_and_absent_scan_root_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(scan_elf_needed(dir.path().to_str().unwrap())
            .unwrap()
            .is_empty());
        std::fs::write(dir.path().join("broken"), b"\x7fELFbroken").unwrap();
        assert!(scan_elf_needed(dir.path().to_str().unwrap()).is_err());
        assert!(scan_elf_metadata(&dir.path().join("absent")).is_err());
    }
}
