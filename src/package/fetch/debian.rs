// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::HashMap;
use std::io::Read;

use crate::error::{SpmError, SpmResult};

pub fn parse_deb822(content: &str) -> Vec<HashMap<String, String>> {
    let mut entries = Vec::new();
    let mut current_entry = HashMap::new();
    let mut current_key = String::new();
    let mut current_value = String::new();

    for line in content.lines() {
        if line.is_empty() {
            if !current_key.is_empty() {
                current_entry.insert(current_key.clone(), current_value.trim().to_string());
                current_key.clear();
                current_value.clear();
            }
            if !current_entry.is_empty() {
                entries.push(std::mem::take(&mut current_entry));
            }
            continue;
        }

        if line.starts_with(' ') || line.starts_with('\t') {
            if !current_key.is_empty() {
                current_value.push('\n');
                current_value.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            if !current_key.is_empty() {
                current_entry.insert(current_key.clone(), current_value.trim().to_string());
            }
            current_key = k.trim().to_string();
            current_value = v.trim().to_string();
        }
    }

    if !current_key.is_empty() {
        current_entry.insert(current_key, current_value.trim().to_string());
    }
    if !current_entry.is_empty() {
        entries.push(current_entry);
    }

    entries
}

fn decompress_packages(data: Vec<u8>) -> SpmResult<String> {
    if data.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = flate2::read::GzDecoder::new(&data[..]);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| SpmError::compression(format!("Failed to decompress gz: {e}")))?;
        Ok(text)
    } else if data.len() > 4 && data.starts_with(b"\xfd7zXZ") {
        let mut decoder = xz2::read::XzDecoder::new(&data[..]);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| SpmError::compression(format!("Failed to decompress xz: {e}")))?;
        Ok(text)
    } else {
        String::from_utf8(data)
            .map_err(|e| SpmError::invalid_format(format!("Invalid UTF-8 in Packages file: {e}")))
    }
}

fn host_arch() -> String {
    let arch = std::env::consts::ARCH;
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "armhf",
        other => other,
    }
    .to_string()
}
