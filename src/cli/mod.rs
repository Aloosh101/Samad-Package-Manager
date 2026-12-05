// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

pub mod args;
pub mod client;
pub mod group;
mod guardian;
mod local_archive;
mod scripts;

#[cfg(test)]
mod tests {
    use clap::Parser;

    #[test]
    fn test_submodule_access() {
        let result = crate::cli::args::SpmArgs::try_parse_from(["spm", "install", "pkg"]);
        assert!(result.is_ok());
    }
}
