// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

pub mod build;
pub mod cleanup;
pub mod deb;
pub mod extract;
pub mod fetch;
pub mod hooks;
pub mod install;
pub mod policy;
pub mod query;
pub mod resolver;
pub mod rpm;
pub mod sam;
pub mod sandbox;
pub mod scripts;
pub mod solver;
pub mod store;
pub mod transaction;
pub mod triggers;
pub mod verify;

#[cfg(test)]
mod tests {
    #[test]
    fn test_public_api_accessible() {
        // remove_package is re-exported via `pub use remove::remove_package`
        // so it's accessible at install::remove_package, not install::remove::remove_package
        let _: fn(&str) -> crate::error::SpmResult<()> = crate::package::install::remove_package;
        let _ = crate::package::resolver::bump_dep_cache_epoch;
    }
}

pub mod journal;

pub mod runtime;

pub mod candidate;
pub mod capability;
pub mod compatibility;

pub mod environment;
