// SPDX-License-Identifier: GPL-3.0-or-later
use crate::error::{SpmError, SpmResult};
use goblin::elf;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfArchitecture {
    pub machine: u16,
    pub is_64: bool,
    pub little_endian: bool,
}
#[derive(Debug, Clone)]
pub struct ElfMetadata {
    pub interpreter: Option<String>,
    pub gnu_hash: bool,
    pub required_symbols: BTreeSet<String>,
    pub exported_symbols: BTreeSet<String>,
    pub required_symbols_by_library: BTreeMap<String, BTreeSet<String>>,
    pub legacy_rpath: bool,
    pub architecture: ElfArchitecture,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub required_versions: BTreeMap<String, BTreeSet<String>>,
    pub provided_versions: BTreeSet<String>,
}
fn invalid(message: &str) -> SpmError {
    SpmError::invalid_format(message)
}
pub fn inspect_elf(path: &Path) -> SpmResult<ElfMetadata> {
    inspect_bytes(&std::fs::read(path)?)
}
pub(crate) fn inspect_bytes(bytes: &[u8]) -> SpmResult<ElfMetadata> {
    let binary =
        elf::Elf::parse(bytes).map_err(|e| invalid(&format!("Failed to parse ELF: {e}")))?;
    let string = |offset| {
        binary
            .dynstrtab
            .get_at(offset)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| invalid("Invalid ELF version string offset"))
    };
    let mut required_versions = BTreeMap::<String, BTreeSet<String>>::new();
    if let Some(section) = &binary.verneed {
        let mut total = 0;
        for need in section.iter() {
            total += 1;
            let library = string(need.vn_file)?;
            let mut count = 0;
            for aux in need.iter() {
                count += 1;
                required_versions
                    .entry(library.clone())
                    .or_default()
                    .insert(string(aux.vna_name)?);
            }
            if count != need.vn_cnt as usize {
                return Err(invalid("Truncated ELF version requirements"));
            }
        }
        let expected = binary
            .section_headers
            .iter()
            .find(|s| s.sh_type == elf::section_header::SHT_GNU_VERNEED)
            .map_or(0, |s| s.sh_info as usize);
        if total != expected {
            return Err(invalid("Truncated ELF version requirement table"));
        }
    }
    let mut provided_versions = BTreeSet::new();
    if let Some(section) = &binary.verdef {
        let mut total = 0;
        for definition in section.iter() {
            total += 1;
            let mut count = 0;
            for aux in definition.iter() {
                count += 1;
                provided_versions.insert(string(aux.vda_name)?);
            }
            if count != definition.vd_cnt as usize {
                return Err(invalid("Truncated ELF version definition"));
            }
        }
        let expected = binary
            .section_headers
            .iter()
            .find(|s| s.sh_type == elf::section_header::SHT_GNU_VERDEF)
            .map_or(0, |s| s.sh_info as usize);
        if total != expected {
            return Err(invalid("Truncated ELF version definition table"));
        }
    }
    // goblin uses section headers for GNU versions. Do not silently lose requirements
    // on binaries with stripped section tables and dynamic version tags.
    if binary
        .dynamic
        .as_ref()
        .is_some_and(|d| d.dyns.iter().any(|e| e.d_tag == elf::dynamic::DT_VERNEED))
        && binary.verneed.is_none()
    {
        return Err(invalid(
            "ELF dynamic version requirements lack a readable section table",
        ));
    }
    if binary
        .dynamic
        .as_ref()
        .is_some_and(|d| d.dyns.iter().any(|e| e.d_tag == elf::dynamic::DT_VERDEF))
        && binary.verdef.is_none()
    {
        return Err(invalid(
            "ELF dynamic version definitions lack a readable section table",
        ));
    }
    let mut version_names = BTreeMap::<u16, String>::new();
    let mut version_libraries = BTreeMap::<u16, String>::new();
    if let Some(needs) = &binary.verneed {
        for need in needs.iter() {
            let library = string(need.vn_file)?;
            for auxiliary in need.iter() {
                let index = auxiliary.vna_other & 0x7fff;
                version_names.insert(index, string(auxiliary.vna_name)?);
                version_libraries.insert(index, library.clone());
            }
        }
    }
    if let Some(definitions) = &binary.verdef {
        for definition in definitions.iter() {
            if let Some(auxiliary) = definition.iter().next() {
                version_names.insert(definition.vd_ndx & 0x7fff, string(auxiliary.vda_name)?);
            }
        }
    }
    let mut required_symbols = BTreeSet::new();
    let mut exported_symbols = BTreeSet::new();
    let mut required_symbols_by_library = BTreeMap::<String, BTreeSet<String>>::new();
    for (index, symbol) in binary.dynsyms.iter().enumerate() {
        if symbol.st_bind() == elf::sym::STB_LOCAL {
            continue;
        }
        let Some(name) = binary
            .dynstrtab
            .get_at(symbol.st_name)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let version = binary
            .versym
            .as_ref()
            .and_then(|versions| versions.get_at(index));
        let version_index = version.as_ref().map_or(1, |version| version.version());
        let qualified = if version_index > 1 {
            format!(
                "{name}@{}",
                version_names
                    .get(&version_index)
                    .ok_or_else(|| invalid("ELF symbol has an unreadable version index"))?
            )
        } else {
            name.to_owned()
        };
        if symbol.st_shndx == elf::section_header::SHN_UNDEF as usize {
            if symbol.st_bind() != elf::sym::STB_WEAK {
                required_symbols.insert(qualified.clone());
                if let Some(library) = version_libraries.get(&version_index) {
                    required_symbols_by_library
                        .entry(library.clone())
                        .or_default()
                        .insert(qualified);
                }
            }
        } else if !matches!(
            symbol.st_visibility(),
            elf::sym::STV_HIDDEN | elf::sym::STV_INTERNAL
        ) {
            exported_symbols.insert(qualified);
            if version.as_ref().is_none_or(|version| !version.is_hidden()) {
                exported_symbols.insert(name.to_owned());
            }
        }
    }
    Ok(ElfMetadata {
        interpreter: binary.interpreter.map(str::to_owned),
        gnu_hash: binary.dynamic.as_ref().is_some_and(|dynamic| dynamic.dyns.iter().any(|entry| entry.d_tag == elf::dynamic::DT_GNU_HASH)),
        required_symbols,
        exported_symbols,
        required_symbols_by_library,
        legacy_rpath: binary.dynamic.as_ref().is_some_and(|dynamic| {
            dynamic
                .dyns
                .iter()
                .any(|entry| entry.d_tag == elf::dynamic::DT_RPATH)
                && !dynamic
                    .dyns
                    .iter()
                    .any(|entry| entry.d_tag == elf::dynamic::DT_RUNPATH)
        }),
        architecture: ElfArchitecture {
            machine: binary.header.e_machine,
            is_64: binary.is_64,
            little_endian: binary.little_endian,
        },
        soname: binary.soname.map(str::to_owned),
        needed: binary.libraries.iter().map(|s| (*s).to_owned()).collect(),
        required_versions,
        provided_versions,
    })
}
/// Validate an exact DT_SONAME provider, including architecture and GNU versions.
pub fn validate_compatibility(
    consumer: &ElfMetadata,
    soname: &str,
    provider: &ElfMetadata,
) -> SpmResult<()> {
    if provider.soname.as_deref() != Some(soname) {
        return Err(invalid("ELF provider SONAME mismatch"));
    }
    if consumer.architecture != provider.architecture {
        return Err(invalid("ELF provider architecture mismatch"));
    }
    if let Some(required) = consumer.required_versions.get(soname) {
        if !required.is_subset(&provider.provided_versions) {
            return Err(invalid("ELF provider lacks required symbol versions"));
        }
    }
    if consumer
        .required_symbols_by_library
        .get(soname)
        .is_some_and(|symbols| !symbols.is_subset(&provider.exported_symbols))
    {
        return Err(invalid("ELF provider lacks required versioned symbols"));
    }
    Ok(())
}
/// Exact parent directories of validated providers, for a process-scoped loader environment.
/// This never mutates content-addressed files or the host loader configuration.
pub fn loader_library_path(roots: &[std::path::PathBuf]) -> SpmResult<std::ffi::OsString> {
    let mut directories = BTreeSet::new();
    for root in roots {
        for (path, metadata) in crate::package::fetch::elf_scan::scan_elf_metadata(root)? {
            if metadata.soname.is_some() {
                if let Some(parent) = path.parent() {
                    directories.insert(parent.to_path_buf());
                }
            }
        }
    }
    std::env::join_paths(directories).map_err(|e| invalid(&format!("Invalid ELF loader path: {e}")))
}

pub fn get_dynamic_dependencies(path: &Path) -> SpmResult<Vec<String>> {
    Ok(inspect_elf(path)?.needed)
}
pub fn set_rpath(path: &Path, rpath: &str) -> SpmResult<()> {
    if rpath.as_bytes().contains(&0) {
        return Err(invalid("RPATH contains NUL"));
    }
    let mut bytes = std::fs::read(path)?;
    let (start, old_len) = {
        let binary =
            elf::Elf::parse(&bytes).map_err(|e| invalid(&format!("Failed to parse ELF: {e}")))?;
        let dynamic = binary
            .dynamic
            .as_ref()
            .ok_or_else(|| invalid("Unsupported RPATH edit: no dynamic section"))?;
        let entry = dynamic
            .dyns
            .iter()
            .find(|e| e.d_tag == elf::dynamic::DT_RUNPATH)
            .or_else(|| {
                dynamic
                    .dyns
                    .iter()
                    .find(|e| e.d_tag == elf::dynamic::DT_RPATH)
            })
            .ok_or_else(|| invalid("Unsupported RPATH edit: no existing RUNPATH/RPATH slot"))?;
        let offset = usize::try_from(entry.d_val).map_err(|_| invalid("Invalid RPATH offset"))?;
        let table_size = dynamic.info.strsz;
        if offset >= table_size {
            return Err(invalid("RPATH outside dynamic string table"));
        }
        let start = dynamic
            .info
            .strtab
            .checked_add(offset)
            .ok_or_else(|| invalid("RPATH offset overflow"))?;
        let end = dynamic
            .info
            .strtab
            .checked_add(table_size)
            .filter(|&end| end <= bytes.len())
            .ok_or_else(|| invalid("Truncated dynamic string table"))?;
        let slot = bytes
            .get(start..end)
            .ok_or_else(|| invalid("Invalid RPATH bounds"))?;
        let old_len = slot
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| invalid("Unterminated RPATH"))?;
        if rpath.len() > old_len {
            return Err(invalid(
                "Unsupported RPATH edit: insufficient existing string space",
            ));
        }
        (start, old_len)
    };
    bytes[start..start + old_len].fill(0);
    bytes[start..start + rpath.len()].copy_from_slice(rpath.as_bytes());
    std::fs::write(path, bytes)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes
    }
    fn shared_fixture() -> Vec<u8> {
        let mut bytes = fixture();
        bytes.resize(0x500, 0);
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&0x400u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&2u16.to_le_bytes());
        for (offset, kind, file_offset, size) in [(64, 1u32, 0u64, 0x500u64), (120, 2, 0x100, 96)] {
            bytes[offset..offset + 4].copy_from_slice(&kind.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&file_offset.to_le_bytes());
            bytes[offset + 16..offset + 24].copy_from_slice(&file_offset.to_le_bytes());
            bytes[offset + 32..offset + 40].copy_from_slice(&size.to_le_bytes());
            bytes[offset + 40..offset + 48].copy_from_slice(&size.to_le_bytes());
        }
        let strings = b"\0libfixture.so.1\0FIXTURE_1\0";
        bytes[0x200..0x200 + strings.len()].copy_from_slice(strings);
        for (i, (tag, value)) in [
            (5u64, 0x200u64),
            (10, strings.len() as u64),
            (14, 1),
            (0x6ffffffc, 0x300),
            (0x6ffffffd, 1),
            (0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let offset = 0x100 + i * 16;
            bytes[offset..offset + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&value.to_le_bytes());
        }
        bytes[0x300..0x302].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x304..0x306].copy_from_slice(&2u16.to_le_bytes());
        bytes[0x306..0x308].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&20u32.to_le_bytes());
        bytes[0x314..0x318].copy_from_slice(&17u32.to_le_bytes());
        bytes[0x444..0x448].copy_from_slice(&0x6ffffffdu32.to_le_bytes());
        bytes[0x458..0x460].copy_from_slice(&0x300u64.to_le_bytes());
        bytes[0x460..0x468].copy_from_slice(&28u64.to_le_bytes());
        bytes[0x46c..0x470].copy_from_slice(&1u32.to_le_bytes());
        bytes
    }
    #[test]
    fn actual_gnu_version_requirements_are_parsed() {
        let mut bytes = shared_fixture();
        bytes[0x120..0x128].copy_from_slice(&1u64.to_le_bytes());
        bytes[0x130..0x138].copy_from_slice(&0x6ffffffeu64.to_le_bytes());
        bytes[0x140..0x148].copy_from_slice(&0x6fffffffu64.to_le_bytes());
        bytes[0x300..0x320].fill(0);
        bytes[0x300..0x302].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x302..0x304].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x308..0x30c].copy_from_slice(&16u32.to_le_bytes());
        bytes[0x318..0x31c].copy_from_slice(&17u32.to_le_bytes());
        bytes[0x444..0x448].copy_from_slice(&0x6ffffffeu32.to_le_bytes());
        bytes[0x460..0x468].copy_from_slice(&32u64.to_le_bytes());
        let parsed = inspect_bytes(&bytes).unwrap();
        assert_eq!(parsed.needed, ["libfixture.so.1"]);
        assert!(parsed.required_versions["libfixture.so.1"].contains("FIXTURE_1"));
        bytes[0x302..0x304].copy_from_slice(&2u16.to_le_bytes());
        assert!(inspect_bytes(&bytes).is_err());
    }

    #[test]
    fn actual_soname_architecture_and_versions_are_checked() {
        let provider = inspect_bytes(&shared_fixture()).unwrap();
        assert_eq!(provider.soname.as_deref(), Some("libfixture.so.1"));
        assert!(provider.provided_versions.contains("FIXTURE_1"));
        let mut consumer = provider.clone();
        consumer
            .required_versions
            .insert("libfixture.so.1".into(), ["FIXTURE_1".into()].into());
        validate_compatibility(&consumer, "libfixture.so.1", &provider).unwrap();
        consumer
            .required_versions
            .get_mut("libfixture.so.1")
            .unwrap()
            .insert("FIXTURE_2".into());
        assert!(validate_compatibility(&consumer, "libfixture.so.1", &provider).is_err());
        consumer.required_versions.clear();
        consumer.architecture.machine = 183;
        assert!(validate_compatibility(&consumer, "libfixture.so.1", &provider).is_err());
        assert!(validate_compatibility(&provider, "libfixture.so", &provider).is_err());
    }

    #[test]
    fn absent_rpath_is_an_error_and_preserves_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let bytes = fixture();
        std::fs::write(file.path(), &bytes).unwrap();
        assert!(set_rpath(file.path(), "$ORIGIN/lib").is_err());
        assert_eq!(std::fs::read(file.path()).unwrap(), bytes);
    }
    #[test]
    fn malformed_elf_is_rejected() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"\x7fELFbroken").unwrap();
        assert!(get_dynamic_dependencies(file.path()).is_err());
    }
}
