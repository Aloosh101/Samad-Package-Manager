// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use crate::error::SpmResult;
use crate::types::PackageId;
use rusqlite::{Connection, OptionalExtension};

/// None means legacy/unknown; it must not authorize automatic removal.
pub fn get_install_reason(conn: &Connection, package: &PackageId) -> SpmResult<Option<bool>> {
    Ok(conn
        .query_row(
            "SELECT reason FROM install_reasons WHERE name=?1 AND format=?2",
            rusqlite::params![package.name, serde_json::to_string(&package.format)?],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|reason| reason == "automatic"))
}

/// Explicit requests promote automatic installs; dependency updates never demote manual ones.
pub fn set_install_reason(
    conn: &Connection,
    package: &PackageId,
    automatic: bool,
) -> SpmResult<()> {
    conn.execute("INSERT INTO install_reasons(name,format,reason) VALUES(?1,?2,?3)
        ON CONFLICT(name,format) DO UPDATE SET reason=CASE
        WHEN install_reasons.reason='manual' OR excluded.reason='manual' THEN 'manual' ELSE 'automatic' END",
        rusqlite::params![package.name, serde_json::to_string(&package.format)?, if automatic { "automatic" } else { "manual" }])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manual_requests_are_never_demoted_by_dependency_updates() {
        let conn = Connection::open_in_memory().unwrap();
        super::super::init_schema(&conn).unwrap();
        let pid = PackageId::new("fixture", crate::types::PackageFormat::Sam);
        assert_eq!(get_install_reason(&conn, &pid).unwrap(), None);
        set_install_reason(&conn, &pid, true).unwrap();
        assert_eq!(get_install_reason(&conn, &pid).unwrap(), Some(true));
        set_install_reason(&conn, &pid, false).unwrap();
        set_install_reason(&conn, &pid, true).unwrap();
        assert_eq!(get_install_reason(&conn, &pid).unwrap(), Some(false));
    }
}
