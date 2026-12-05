// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use sequoia_openpgp::{cert::CertParser, parse::Parse};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path)?;
        if path.ends_with(".xml") {
            let metalink = spm::config::repos::mirrors::parse_metalink(&bytes)?;
            println!(
                "{} mirrors={} sha256={}",
                path,
                metalink.bases.len(),
                metalink.sha256
            );
            continue;
        }
        for certificate in CertParser::from_bytes(&bytes)? {
            println!("{} {}", path, certificate?.fingerprint().to_hex());
        }
    }
    Ok(())
}
