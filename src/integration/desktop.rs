// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use std::{collections::{BTreeMap, BTreeSet}, path::Path};
use crate::error::{SpmError, SpmResult};

/// Native desktop/MIME association compilation. A malformed input or an unreadable
/// directory is a failed operation, never a cache-update success shim.
pub fn desktop_database(app_dir: &Path) -> SpmResult<Vec<u8>> {
    let mut map = BTreeMap::<String, BTreeSet<String>>::new();
    if app_dir.exists() {
        let mut entries = std::fs::read_dir(app_dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") { continue; }
            if !entry.file_type()?.is_file() { return Err(SpmError::other("Desktop database input must be a regular file; symlink adapters require managed resolution")); }
            let basename = entry.file_name().into_string().map_err(|_| SpmError::other("Non-UTF-8 desktop basename"))?;
            if basename.contains([';', '\n', '\r']) { return Err(SpmError::other("Unsafe desktop basename")); }
            let body = crate::package::extract::read_bounded(std::fs::File::open(&path)?, 1024*1024)?;
            let content = std::str::from_utf8(&body).map_err(|_| SpmError::other("Invalid desktop UTF-8"))?;
            let mut main = false;
            for line in content.lines() {
                let line = line.trim();
                if line.starts_with('[') { main = line == "[Desktop Entry]"; continue; }
                if main {
                    if let Some(types) = line.strip_prefix("MimeType=") {
                        for kind in types.split(';').filter(|s| !s.is_empty()) {
                            let parts: Vec<_> = kind.split('/').collect();
                            if parts.len() != 2 || parts.iter().any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))) {
                                return Err(SpmError::other("Invalid desktop MIME type"));
                            }
                            map.entry(kind.to_owned()).or_default().insert(basename.clone());
                        }
                    }
                }
            }
        }
    }
    let mut output = String::from("[MIME Cache]\n");
    for (kind, apps) in map { output.push_str(&format!("{kind}={};\n", apps.into_iter().collect::<Vec<_>>().join(";"))); }
    Ok(output.into_bytes())
}

pub fn update_desktop_database(app_dir: &Path) -> SpmResult<()> {
    if !app_dir.exists() { return Ok(()); }
    let output = desktop_database(app_dir)?;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let mut staged = tempfile::NamedTempFile::new_in(app_dir)?;
    staged.write_all(&output)?;
    staged.as_file().set_permissions(std::fs::Permissions::from_mode(0o644))?;
    staged.as_file().sync_all()?;
    staged.persist(app_dir.join("mimeinfo.cache")).map_err(|e| e.error)?;
    std::fs::File::open(app_dir)?.sync_all()?;
    Ok(())
}
