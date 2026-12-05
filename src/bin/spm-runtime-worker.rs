// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
fn main() {
    if let Err(error) = spm::package::runtime::run_native_wrapper() {
        eprintln!("spm runtime: {error}");
        std::process::exit(125);
    }
}
