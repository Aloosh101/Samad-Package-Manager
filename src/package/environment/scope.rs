// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Application identity and storage paths. Authorization must use socket credentials.
use super::{environments_dir, EnvironmentDescriptor};
use crate::error::{SpmError, SpmResult};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum InstallScope {
    System,
    User { uid: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedApplication {
    pub scope: InstallScope,
    pub application: String,
}

impl ScopedApplication {
    pub fn new(scope: InstallScope, application: impl Into<String>) -> SpmResult<Self> {
        let application = application.into();
        crate::package::fetch::validate_package_name(&application)?;
        if matches!(scope, InstallScope::System) && matches!(application.as_str(), ".users" | ".plans" | ".integrations" | ".script-inputs") {
            return Err(SpmError::other("Application name is reserved for environment metadata"));
        }
        if matches!(scope, InstallScope::User { uid: 0 }) {
            return Err(SpmError::other("User scope requires a non-root identity"));
        }
        Ok(Self { scope, application })
    }

    /// Check the server's authenticated peer, never an identity supplied by a client.
    pub fn authorize_mutation(&self, peer_uid: u32) -> SpmResult<()> {
        match self.scope {
            InstallScope::System if peer_uid == 0 => Ok(()),
            InstallScope::User { uid } if uid != 0 && uid == peer_uid => Ok(()),
            InstallScope::System => Err(SpmError::other("System scope requires root; use sudo")),
            InstallScope::User { .. } => Err(SpmError::other(
                "User scope does not match the authenticated caller",
            )),
        }
    }
}

pub fn application_root_at(base: &Path, app: &ScopedApplication) -> SpmResult<PathBuf> {
    // Validate again because deserialization can construct an identity directly.
    let app = ScopedApplication::new(app.scope, &app.application)?;
    Ok(match app.scope {
        InstallScope::System => base.join(app.application),
        InstallScope::User { uid } => base
            .join(".users")
            .join(uid.to_string())
            .join(app.application),
    })
}

pub fn descriptor_path(app: &ScopedApplication) -> SpmResult<PathBuf> {
    Ok(application_root_at(&environments_dir(), app)?.join("current.json"))
}

pub fn library_view(
    app: &ScopedApplication,
    descriptor: &EnvironmentDescriptor,
) -> SpmResult<PathBuf> {
    if app.application != descriptor.application {
        return Err(SpmError::other(
            "Environment belongs to another application",
        ));
    }
    descriptor.validate()?;
    let id = crate::util::hash::hash_bytes(&serde_json::to_vec_pretty(descriptor)?);
    Ok(application_root_at(&environments_dir(), app)?
        .join(id)
        .join("libraries"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_paths_preserve_legacy_and_user_paths_are_separate() {
        let base = Path::new("/state/environments");
        let system = ScopedApplication::new(InstallScope::System, "hello").unwrap();
        let user = ScopedApplication::new(InstallScope::User { uid: 1000 }, "hello").unwrap();
        assert_eq!(
            application_root_at(base, &system).unwrap(),
            base.join("hello")
        );
        assert_eq!(
            application_root_at(base, &user).unwrap(),
            base.join(".users/1000/hello")
        );
        assert!(ScopedApplication::new(InstallScope::User { uid: 0 }, "hello").is_err());
        assert!(ScopedApplication::new(InstallScope::System, "../hello").is_err());
    }

    #[test]
    fn mutation_authority_is_bound_to_authenticated_peer() {
        let system = ScopedApplication::new(InstallScope::System, "hello").unwrap();
        let user = ScopedApplication::new(InstallScope::User { uid: 1000 }, "hello").unwrap();
        assert!(system.authorize_mutation(0).is_ok());
        assert!(system.authorize_mutation(1000).is_err());
        assert!(user.authorize_mutation(1000).is_ok());
        assert!(user.authorize_mutation(1001).is_err());
        assert!(user.authorize_mutation(0).is_err());
        let forged = ScopedApplication {
            scope: InstallScope::User { uid: 0 },
            application: "hello".into(),
        };
        assert!(forged.authorize_mutation(0).is_err());
    }
}
