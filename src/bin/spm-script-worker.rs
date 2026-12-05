// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--protocol-version") {
        println!("spm-script-worker private-debian-v1");
        return;
    }
    let result = std::env::args()
        .nth(1)
        .ok_or_else(|| spm::error::SpmError::other("Missing script request"))
        .and_then(|directory| {
            spm::package::compatibility::worker::run(std::path::Path::new(&directory))
        });
    if let Err(error) = result {
        eprintln!("Compatibility worker failed: {error}");
        std::process::exit(125);
    }
}
