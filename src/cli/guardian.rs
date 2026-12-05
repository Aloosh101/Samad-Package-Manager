// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use crate::error::{SpmError, SpmResult};
use crate::isolation::guardian::Guardian;
use std::path::Path;

/// Migration guard: legacy commands must never execute a native manager.
pub fn run(_plan_path: &Path, _manager: &Path, _args: &[String], _yes: bool) -> SpmResult<()> {
    Err(SpmError::other("Guardian no longer launches package managers; use observation of an externally started transaction"))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffPlan {
    packages: Vec<String>,
    files: Vec<std::path::PathBuf>,
}

pub fn attach(
    pid: u32,
    cgroup: &Path,
    plan: &Path,
    before_mutation: bool,
    yes: bool,
    unit: Option<&str>,
) -> SpmResult<()> {
    use crate::isolation::guardian::{process::AttachedTransaction, ApprovedPlan};
    use std::io::{IsTerminal, Write};
    require_root()?;
    if !before_mutation {
        return Err(SpmError::other("Attach requires --before-mutation confirmation; passive observation cannot authorize cleanup"));
    }
    let input: HandoffPlan = serde_json::from_slice(&std::fs::read(plan)?)?;
    crate::db::with_write_lock(|conn| {
        let base = crate::config::paths::db_base();
        Guardian::recover_committed(&base.join("guardian"), conn)?;
        Guardian::recover(&base.join("guardian"))?;
        let process = AttachedTransaction::attach(pid, cgroup)?;
        let plan = ApprovedPlan::from_database(conn, &input.packages, &input.files)?;
        let mut guardian = Guardian::prepare_attached(
            &base.join("guardian"),
            &base.join("guardian-journal"),
            plan,
            &process,
        )?;
        let observer = unit
            .map(|name| {
                crate::isolation::guardian::completion::ServiceObserver::bind(
                    name,
                    &process.identity(),
                    pid,
                )
            })
            .transpose()?;
        guardian.record.service_binding = observer.as_ref().map(|o| o.binding.clone());
        guardian.record.ownership = Some(crate::isolation::guardian::OwnershipSnapshot::capture(
            conn,
            &guardian.record.plan,
        )?);
        guardian.persist()?;
        eprintln!(
            "Guardian {}: externally started transaction; complete handoff plan:",
            guardian.record.id
        );
        for file in guardian.record.plan.files() {
            eprintln!("  {} ({})", file.path.display(), file.package);
        }
        let approved = if yes {
            true
        } else if std::io::stdin().is_terminal() {
            eprint!("Approve this transaction and resume its existing cgroup? [y/N]: ");
            std::io::stderr().flush()?;
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        } else {
            false
        };
        if !approved {
            guardian.cancel_attached()?;
            return Err(SpmError::other(
                "Handoff cancelled; external transaction remains frozen, no files changed",
            ));
        }
        process.verify_frozen()?;
        if let Some(observer) = &observer {
            observer.verify_binding()?;
        }
        guardian.approve()?;
        guardian.capture_and_clean()?;
        if let Some(observer) = &observer {
            if let Err(error) = observer.verify_binding() {
                guardian.require_repair(&error.to_string())?;
                return Err(error);
            }
        }
        guardian.resume_attached(&process)?;
        let observed = (|| -> SpmResult<_> {
            if let Some(observer) = &observer {
                let (boundary, outcome) = observer.wait_completion(&process)?;
                guardian.record.cgroup_pruned = boundary.is_pruned();
                Ok(outcome)
            } else {
                process.wait()
            }
        })();
        if let Ok(outcome) = &observed {
            guardian.record.external_outcome = Some(outcome.clone());
            guardian.persist()?;
        }
        if matches!(
            observed,
            Ok(crate::isolation::guardian::process::ExternalOutcome::Success)
        ) {
            let snapshot = guardian
                .record
                .ownership
                .clone()
                .ok_or_else(|| SpmError::other("Missing ownership binding"))?;
            let session_id = guardian.record.id.clone();
            return guardian.finalize(conn, true, |tx, plan| {
                if crate::isolation::guardian::OwnershipSnapshot::capture(tx, plan)? != snapshot { return Err(SpmError::other("Guardian ownership changed since approval")); }
                snapshot.release(tx)?;
                tx.execute_batch("CREATE TABLE IF NOT EXISTS guardian_partial_packages(name TEXT NOT NULL, format TEXT NOT NULL, session TEXT NOT NULL, released_paths TEXT NOT NULL, PRIMARY KEY(name,format,session))")?;
                for name in plan.packages() {
                    tx.execute("INSERT OR REPLACE INTO guardian_partial_packages SELECT name,format,?2,?3 FROM installed_packages WHERE name=?1 AND origin='spm'", rusqlite::params![name, session_id, serde_json::to_string(&plan.files().iter().filter(|f| &f.package == name).map(|f| &f.path).collect::<Vec<_>>())?])?;
                    release_installed_identity(tx, name)?;
                }
                Ok(())
            });
        }
        let reason = format!("External outcome {observed:?}; trustworthy successful completion unavailable. Reconcile state and acknowledge guardian {}", guardian.record.id);
        guardian.require_repair(&reason)?;
        Err(SpmError::other(reason))
    })
}

fn release_installed_identity(conn: &rusqlite::Connection, name: &str) -> SpmResult<()> {
    let deleted = serde_json::to_string(&crate::types::FileAction::Deleted)?;
    conn.execute("DELETE FROM install_reasons WHERE name=?1 AND format IN (SELECT format FROM installed_packages WHERE name=?1 AND origin='spm' AND NOT EXISTS (SELECT 1 FROM files WHERE package=installed_packages.name AND format=installed_packages.format AND action!=?2 AND id IN (SELECT MAX(id) FROM files GROUP BY package,format,filepath)))", rusqlite::params![name, deleted])?;
    conn.execute("DELETE FROM installed_packages WHERE name=?1 AND origin='spm' AND NOT EXISTS (SELECT 1 FROM files WHERE package=installed_packages.name AND format=installed_packages.format AND action!=?2 AND id IN (SELECT MAX(id) FROM files GROUP BY package,format,filepath))", rusqlite::params![name, deleted])?;
    Ok(())
}

fn require_root() -> SpmResult<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(SpmError::permission_denied(
            "Guardian recovery inspection and acknowledgement require root",
        ));
    }
    Ok(())
}

pub fn status(id: Option<&str>) -> SpmResult<()> {
    require_root()?;
    crate::db::with_read_lock(|_conn| {
        let base = crate::config::paths::db_base();
        let sessions = base.join("guardian");
        if let Some(id) = id {
            println!(
                "{}",
                serde_json::to_string_pretty(&Guardian::read(&sessions, id)?)?
            );
            return Ok(());
        }
        let mut states = Vec::new();
        if sessions.exists() {
            for entry in std::fs::read_dir(&sessions)? {
                let path = entry?.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    let id = path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| SpmError::other("Invalid guardian record filename"))?;
                    states.push(Guardian::read(&sessions, id)?);
                }
            }
        }
        let guardian_journal = base.join("guardian-journal");
        let mut guardian_pending = Vec::new();
        if guardian_journal.exists() {
            for entry in std::fs::read_dir(&guardian_journal)? {
                let path = entry?.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    guardian_pending.push(serde_json::from_slice::<serde_json::Value>(
                        &std::fs::read(path)?,
                    )?);
                }
            }
        }
        let normal = base.join("journal");
        let mut pending = Vec::new();
        if normal.exists() {
            for entry in std::fs::read_dir(&normal)? {
                let path = entry?.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    pending.push(serde_json::from_slice::<serde_json::Value>(
                        &std::fs::read(path)?,
                    )?);
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({ "guardian_sessions": states, "guardian_filesystem_journals": guardian_pending, "filesystem_journals": pending, "guardian_repair_required": base.join("guardian-journal/repair-required").exists(), "filesystem_repair_required": normal.join("repair-required").exists(), "policy": "Reconcile package-manager, database and filesystem state manually before acknowledgement; backups and partial native changes are preserved" })
            )?
        );
        Ok(())
    })
}

pub fn repair(
    id: Option<&str>,
    normal_journal: bool,
    guardian_journal: bool,
    note: &str,
    acknowledge_reconciled: bool,
) -> SpmResult<()> {
    require_root()?;
    if normal_journal && guardian_journal {
        return Err(SpmError::other(
            "Choose either --normal-journal or --guardian-journal",
        ));
    }
    if !acknowledge_reconciled {
        return Err(SpmError::other("Repair acknowledgement requires --acknowledge-reconciled after operator inspection and reconciliation"));
    }
    crate::db::with_repair_lock(|_conn| {
        let base = crate::config::paths::db_base();
        if guardian_journal {
            crate::isolation::guardian::acknowledge_guardian_journal(
                &base.join("guardian"),
                &base.join("guardian-journal"),
                id,
                note,
            )?;
        } else if normal_journal {
            crate::isolation::guardian::acknowledge_filesystem_repair(
                &base.join("journal"),
                id,
                note,
            )?;
        } else {
            let id = id.ok_or_else(|| {
                SpmError::other("Guardian repair acknowledgement requires a transaction UUID")
            })?;
            Guardian::acknowledge_repair(&base.join("guardian"), id, note)?;
        }
        if guardian_journal && base.join("guardian-journal/repair-required").exists() {
            println!("Journal reconciliation recorded; unresolved guardian sessions still require acknowledgement. Backups and external changes were preserved.");
        } else {
            println!("Reconciliation acknowledged. Recovery records were archived; original backups and external changes were preserved.");
        }
        Ok(())
    })
}

#[cfg(test)]
mod native_boundary_tests {
    use super::*;
    use std::path::PathBuf;
    #[test]
    fn installed_release_preserves_remaining_ownership_and_other_formats() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE installed_packages(name TEXT,format TEXT,origin TEXT); CREATE TABLE install_reasons(name TEXT,format TEXT,reason TEXT); CREATE TABLE files(id INTEGER,package TEXT,format TEXT,filepath TEXT,action TEXT); INSERT INTO installed_packages VALUES('p','deb','spm'),('p','rpm','spm'); INSERT INTO install_reasons VALUES('p','deb','manual'),('p','rpm','manual'); INSERT INTO files VALUES(1,'p','deb','/a','\"Created\"'),(2,'p','deb','/a','\"Deleted\"'),(3,'p','rpm','/b','\"Created\"');").unwrap();
        release_installed_identity(&conn, "p").unwrap();
        assert_eq!(
            conn.query_row("SELECT format FROM installed_packages", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "rpm"
        );
        assert_eq!(
            conn.query_row("SELECT format FROM install_reasons", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "rpm"
        );
    }
    #[test]
    fn legacy_guard_rejects_native_launch_before_reading_plan() {
        for name in ["apt-get", "dnf", "rpm", "dpkg"] {
            let error = run(
                Path::new("/nonexistent/plan"),
                &PathBuf::from(format!("/usr/bin/{name}")),
                &[],
                true,
            )
            .unwrap_err();
            assert!(error.to_string().contains("no longer launches"), "{error}");
        }
    }
}
