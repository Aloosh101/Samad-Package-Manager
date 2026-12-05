// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
use crate::error::{SpmError, SpmResult};
use std::io::{IsTerminal, Write};

#[derive(clap::Subcommand, Debug)]
pub enum ScriptCommand {
    /// Inspect exact package identities, script bytes and retained attempt state
    Inspect { id: String },
    /// Cancel an active isolated attempt by its exact retained worker identity
    Cancel { id: String },
    /// Create a new pending request after failure/interruption; never executes it
    Renew { id: String },
    /// Inspect an explicit uncontained host attempt, including interrupted phases
    InspectHost { id: String },
    /// Record manual host reconciliation; preserves evidence and repair gates
    AcknowledgeHost {
        id: String,
        #[arg(long)]
        note: String,
    },
    /// One attempt in a private compatibility root; never grants host execution
    Authorize {
        id: String,
        #[arg(long, required = true)]
        allow_unsupported_script: bool,
    },
}
pub fn execute(command: &ScriptCommand) -> SpmResult<()> {
    if let ScriptCommand::InspectHost { id } | ScriptCommand::AcknowledgeHost { id, .. } = command {
        crate::package::compatibility::requests::validate_id(id)?;
        let response =
            super::client::send_command("script-host-inspect", serde_json::json!({"id":id}))?;
        println!(
            "{}",
            crate::output::safe_output_text(&serde_json::to_string_pretty(&response["data"])?)
        );
        if let ScriptCommand::AcknowledgeHost { note, .. } = command {
            if !std::io::stdin().is_terminal() {
                return Err(SpmError::other(
                    "Host reconciliation requires terminal confirmation",
                ));
            }
            let expected = format!("ACKNOWLEDGE HOST {id}");
            eprint!("Only after manually reconciling the recorded effects, type '{expected}': ");
            std::io::stderr().flush()?;
            let mut confirmation = String::new();
            std::io::stdin().read_line(&mut confirmation)?;
            if confirmation.trim() != expected {
                return Err(SpmError::other("Host reconciliation cancelled"));
            }
            let response = super::client::send_command(
                "script-host-acknowledge",
                serde_json::json!({"id":id,"note":note,"confirmation":confirmation.trim()}),
            )?;
            println!("{}", response["message"].as_str().unwrap_or(""));
        }
        return Ok(());
    }
    if let ScriptCommand::Cancel { id } | ScriptCommand::Renew { id } = command {
        crate::package::compatibility::requests::validate_id(id)?;
        let action = if matches!(command, ScriptCommand::Cancel { .. }) {
            "script-cancel"
        } else {
            "script-renew"
        };
        let response = super::client::send_command(action, serde_json::json!({"id":id}))?;
        println!("{}", response["message"].as_str().unwrap_or(""));
        return Ok(());
    }
    let (id, authorize) = match command {
        ScriptCommand::Inspect { id } => (id, false),
        ScriptCommand::Authorize { id, .. } => (id, true),
        _ => unreachable!(),
    };
    crate::package::compatibility::requests::validate_id(id)?;
    let response = super::client::send_command("script-inspect", serde_json::json!({"id":id}))?;
    let data = response
        .get("data")
        .ok_or_else(|| SpmError::other("Missing script request report"))?;
    println!(
        "{}",
        crate::output::safe_output_text(&serde_json::to_string_pretty(data)?)
    );
    if !authorize {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(SpmError::other(
            "Script exceptions require typed confirmation in a terminal; -y cannot authorize them",
        ));
    }
    eprintln!(
        "{}",
        crate::output::red("DANGER: UNSUPPORTED PACKAGE SCRIPT EXECUTION")
    );
    eprintln!("SPM cannot interpret this script as reviewed native actions. This permits one attempt in a private filesystem with no network or host service sockets. It may corrupt its private installation or fail. Host execution and missing-signature exceptions are NOT authorized. No fallback will run on the host.");
    eprint!("Type the full request ID to accept responsibility for this attempt: ");
    std::io::stderr().flush()?;
    let mut confirmation = String::new();
    std::io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != id {
        return Err(SpmError::other("Script consent cancelled"));
    }
    let result = super::client::send_command(
        "script-authorize",
        serde_json::json!({"id":id,"confirmation":confirmation.trim(),"allow_unsupported_script":true}),
    )?;
    println!("{}", result["message"].as_str().unwrap_or(""));
    Ok(())
}
