// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::types::PackageId;

const DEFAULT_TTL_SECS: u64 = 300;
const CACHE_EPOCH_KEY: &str = "__epoch__";

struct CacheEntry {
    packages: Vec<PackageId>,
    inserted_at: Instant,
}

pub struct DependencyCache {
    epoch: u64,
    scope: String,
    ttl: Duration,
    entries: HashMap<String, CacheEntry>,
}

impl DependencyCache {
    pub fn new() -> Self {
        Self {
            epoch: 0,
            scope: String::new(),
            ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            entries: HashMap::new(),
        }
    }

    pub fn with_ttl(ttl_secs: u64) -> Self {
        Self {
            epoch: 0,
            scope: String::new(),
            ttl: Duration::from_secs(ttl_secs),
            entries: HashMap::new(),
        }
    }

    fn cache_key(root: &PackageId, strategy: u8) -> String {
        format!(
            "{}:e{}",
            serde_json::to_string(root).expect("serializable package identity"),
            strategy
        )
    }

    pub fn set_scope(&mut self, scope: String) {
        if self.scope != scope {
            self.invalidate_all();
            self.scope = scope;
        }
    }

    pub fn get(&self, root: &PackageId, strategy: u8) -> Option<Vec<PackageId>> {
        let key = Self::cache_key(root, strategy);
        let entry = self.entries.get(&key)?;
        if entry.inserted_at.elapsed() > self.ttl {
            return None;
        }
        Some(entry.packages.clone())
    }

    pub fn set(&mut self, root: &PackageId, strategy: u8, packages: Vec<PackageId>) {
        let key = Self::cache_key(root, strategy);
        self.entries.insert(
            key,
            CacheEntry {
                packages,
                inserted_at: Instant::now(),
            },
        );
    }

    pub fn invalidate_all(&mut self) {
        self.epoch += 1;
        self.entries.clear();
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bump_epoch(&mut self) {
        self.invalidate_all();
    }
}

impl Default for DependencyCache {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_CACHE_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn bump_dep_cache_epoch() {
    GLOBAL_CACHE_EPOCH.fetch_add(1, Ordering::Relaxed);
}

pub fn current_dep_cache_epoch() -> u64 {
    GLOBAL_CACHE_EPOCH.load(Ordering::Relaxed)
}
