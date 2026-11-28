// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

pub mod deb;
pub mod rpm;

pub use deb::extract_deb;
pub use rpm::extract_rpm;
