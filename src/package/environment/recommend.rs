// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure evidence-based recommendations. Absence of advisory data is never safety proof.
use super::{PermissionProfile, RuntimeMode};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AdvisoryEvidence {
    Unknown,
    Stale,
    NoMatch,
    Affected {
        source: String,
        advisory: String,
        fixed_version: Option<String>,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallFacts {
    pub application: String,
    pub private_libraries: usize,
    pub host_libraries: usize,
    pub desktop: bool,
    pub unresolved: Vec<String>,
    pub advisory: AdvisoryEvidence,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recommendation {
    pub application: String,
    pub mode: RuntimeMode,
    pub permissions: PermissionProfile,
    pub confidence: String,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub requires_exception: bool,
}
pub fn recommend_installation(facts: &InstallFacts) -> Recommendation {
    let mode = if facts.private_libraries == 0 {
        RuntimeMode::Direct
    } else {
        RuntimeMode::Compatibility
    };
    let mut result = Recommendation {
        application: facts.application.clone(), mode, permissions: PermissionProfile::Normal,
        confidence: if facts.unresolved.is_empty() { "medium" } else { "low" }.into(),
        reasons: vec![if mode == RuntimeMode::Direct { "Inspected ELF dependencies are compatible with host providers" } else { "Private dependencies or unresolved runtime requirements need a compatibility environment" }.into()],
        warnings: facts.unresolved.clone(), requires_exception: false,
    };
    if facts.desktop {
        result.reasons.push("Desktop integration detected; retain normal session access unless explicitly restricted".into());
    }
    match &facts.advisory {
        AdvisoryEvidence::Unknown => result
            .warnings
            .push("Security advisory evidence unavailable; safety has not been established".into()),
        AdvisoryEvidence::Stale => result
            .warnings
            .push("Security advisory evidence is stale; refresh before relying on it".into()),
        AdvisoryEvidence::NoMatch => result.warnings.push(
            "No matching advisory in the supplied evidence; this is not a safety certificate"
                .into(),
        ),
        AdvisoryEvidence::Affected {
            advisory,
            fixed_version,
            ..
        } => {
            result.permissions = PermissionProfile::Restricted;
            result.requires_exception = true;
            result.warnings.push(format!(
                "Known vulnerability {advisory}; isolation does not repair it"
            ));
            if let Some(version) = fixed_version {
                result
                    .reasons
                    .push(format!("Prefer fixed version {version}"));
            }
        }
    }
    result
}
