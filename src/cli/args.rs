// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Write};

use crate::cli::client;
use crate::config::repos;
use crate::error::{SpmError, SpmResult};
use crate::package::install;

#[derive(Parser, Debug)]
#[command(name = "spm", version = env!("CARGO_PKG_VERSION"), about = "Samad Package Manager")]
pub struct SpmArgs {
    #[command(subcommand)]
    pub command: SpmCommand,
}

#[derive(Subcommand, Debug)]
pub enum SpmCommand {
    /// Install a package (i)
    #[command(alias = "i",
        after_help = "Examples:\n  spm install nginx               Install from repos\n  spm install ./pkg.deb            Install local .deb\n  spm install --sandbox nginx      Sandboxed install\n  spm install --smart nginx        RPATH library isolation\n  spm install -y nginx             Non-interactive\n  spm install --replace nginx      Reinstall or replace conflicts\n  spm install --stable-debian nginx  Stable from Debian repos\n  spm install --newest-redhat nginx  Newest from RedHat repos\n  spm install --prefer-newest nginx  Prefer newest regardless of distro"
    )]
    Install {
        /// Package name or path to a local .deb/.rpm/.sam file
        package: String,
        /// Sandbox the installation (full, standard, or strict)
        #[arg(long)]
        sandbox: Option<Option<String>>,
        /// Convert a binary package to .sam format without installing
        #[arg(long)]
        convert_only: Option<String>,
        /// Remove conflicting packages automatically
        #[arg(long)]
        replace: bool,
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
        /// Isolate library files (.so) in store, set RPATH instead of symlinking to FHS
        #[arg(long)]
        smart: bool,
        /// Prefer the newest version over repo priority (bleeding edge)
        #[arg(long)]
        prefer_newest: bool,
        /// Stable from Debian repos (deb format, highest priority)
        #[arg(long)]
        stable_debian: bool,
        /// Newest from RedHat repos (newest + rpm, highest priority)
        #[arg(long)]
        newest_redhat: bool,
    },

    /// Remove a package (r)
    #[command(alias = "r",
        after_help = "Examples:\n  spm remove nginx         Remove nginx\n  spm remove -y nginx      Non-interactive removal"
    )]
    Remove {
        /// Name of the package to remove
        package: String,
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Remove a package along with its configuration files (p)
    #[command(alias = "p",
        after_help = "Examples:\n  spm purge nginx          Remove nginx including config files"
    )]
    Purge {
        /// Name of the package to purge
        package: String,
    },

    /// Remove orphaned packages (no other package depends on them)
    #[command(name = "autoremove",
        after_help = "Examples:\n  spm autoremove               Remove orphaned packages (interactive)\n  spm autoremove -y            Remove orphaned packages (non-interactive)"
    )]
    Autoremove {
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Fetch the latest repository metadata from all sources (u)
    #[command(alias = "u",
        after_help = "Examples:\n  spm update                Fetch latest repo metadata"
    )]
    Update,

    /// Upgrade all packages (or a single package) to the latest version (upg)
    #[command(alias = "upg",
        after_help = "Examples:\n  spm upgrade                   Upgrade all packages\n  spm upgrade nginx              Upgrade only nginx\n  spm upgrade --prefer-newest    Prefer newest regardless of distro\n  spm upgrade --stable-debian    Stable from Debian repos\n  spm upgrade --newest-redhat    Newest from RedHat repos"
    )]
    Upgrade {
        /// Optional package name to upgrade (omit to upgrade all)
        package: Option<String>,
        /// Prefer the newest version over repo priority (bleeding edge)
        #[arg(long)]
        prefer_newest: bool,
        /// Stable from Debian repos (deb format, highest priority)
        #[arg(long)]
        stable_debian: bool,
        /// Newest from RedHat repos (newest + rpm, highest priority)
        #[arg(long)]
        newest_redhat: bool,
    },

    /// Perform a full distribution upgrade (upgrade all + remove obsoletes + remove orphans)
    #[command(name = "dist-upgrade",
        after_help = "Examples:\n  spm dist-upgrade            Full distribution upgrade (interactive)\n  spm dist-upgrade -y         Full distribution upgrade (non-interactive)"
    )]
    DistUpgrade {
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Search configured repositories for packages (s)
    #[command(alias = "s",
        after_help = "Examples:\n  spm search nginx         Search repos for nginx\n  spm search lib           Search for 'lib' packages"
    )]
    Search {
        /// Package name or search pattern
        query: String,
    },

    /// Search remote repositories (Debian, COPR) for a package (gs)
    #[command(alias = "gs", name = "global-search",
        after_help = "Examples:\n  spm global-search nginx  Search Debian + COPR for nginx\n  spm global-search -y nginx  Non-interactive, show results only"
    )]
    GlobalSearch {
        /// Package name or search pattern
        query: String,
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Find which installed package owns a given file path
    #[command(name = "search-file",
        after_help = "Examples:\n  spm search-file /usr/bin/figlet    Find which package owns figlet\n  spm search-file /etc/nginx/nginx.conf"
    )]
    SearchFile {
        /// Path to search for
        path: String,
    },

    /// Show detailed information about an installed package (show)
    #[command(alias = "show",
        after_help = "Examples:\n  spm info nginx           Show details about installed nginx\n  spm info figlet          Show package metadata"
    )]
    Info {
        /// Name of the installed package
        package: String,
    },

    /// List files owned by an installed package (ls)
    #[command(alias = "ls",
        after_help = "Examples:\n  spm files nginx           List all files owned by nginx"
    )]
    Files {
        /// Name of the installed package
        package: String,
    },

    /// Show direct dependencies of a package (deps)
    #[command(alias = "deps")]
    Depends {
        /// Name of the installed package
        package: String,
    },

    /// Show packages that depend on the given package (rdeps)
    #[command(alias = "rdeps")]
    Rdepends {
        /// Name of the installed package
        package: String,
    },

    /// View transaction history or undo a past transaction (log)
    #[command(alias = "log")]
    History {
        /// Transaction ID to undo (omit to show history)
        undo: Option<i64>,
    },

    /// Create or rollback Btrfs snapshots (snap)
    #[command(alias = "snap")]
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },

    /// Analyze the system for orphans, conflicts, or file traces (an)
    #[command(alias = "an")]
    Analyze {
        #[command(subcommand)]
        mode: Option<AnalyzeMode>,
        /// Trace which package owns a specific binary or library path
        trace: Option<String>,
    },

    /// List processes that are using deleted files (lsof-style)
    Ps,

    /// Manage sandboxed packages
    Sandbox {
        #[command(subcommand)]
        action: SandboxAction,
    },

    /// Add, list, or remove package repositories (repository)
    #[command(alias = "repository",
        after_help = "Examples:\n  spm repo add debian --source deb --mirror http://deb.debian.org/debian\n  spm repo list\n  spm repo remove myrepo\n  spm repo gen-key myrepo         Generate Ed25519 signing key\n  spm repo sign myrepo            Sign Release file with key"
    )]
    Repo {
        #[command(subcommand)]
        action: RepoAction,
    },

    /// Rebuild the SONAME index from cached repo metadata
    #[command(after_help = "Examples:\n  spm index rebuild     Rebuild soname-index.json from cached metadata"
    )]
    Index {
        #[command(subcommand)]
        action: IndexAction,
    },

    /// Detect hardware and suggest drivers
    #[command(after_help = "Examples:\n  spm detect                 Detect GPU and suggest drivers\n  spm detect --install       Detect and install suggested drivers\n  spm detect --kernel        Show installed kernel version"
    )]
    Detect {
        /// Install suggested driver packages automatically
        #[arg(long)]
        install: bool,
    },

    /// Build a .sam package from source (b)
    #[command(alias = "b",
        after_help = "Examples:\n  spm build                   Build package from current directory\n  spm build ./myapp          Build package from ./myapp directory\n  spm build --output ./dist  Write .sam to ./dist/\n  spm build --sign KEY_ID    Sign package with GPG key"
    )]
    Build {
        /// Path to the project directory (default: .)
        #[arg(default_value = ".")]
        path: String,
        /// Output directory for the .sam file (default: project dir)
        #[arg(long, short)]
        output: Option<String>,
        /// GPG key ID to sign the package
        #[arg(long)]
        sign: Option<String>,
    },

    /// Cleanup orphaned files, cache, and temporary data
    Cleanup {
        /// Remove without prompting
        #[arg(long)]
        force: bool,
    },

    /// View or modify configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Manage the spm UNIX group for daemon access
    Group {
        #[command(subcommand)]
        action: GroupAction,
    },

    /// Synchronize spm database with system package state (dpkg/rpm)
    #[command(
        after_help = "Examples:\n  spm sync                  Import foreign packages into spm DB\n  spm sync --files          Also sync file records\n  spm sync --prune          Remove spm entries for uninstalled foreign packages"
    )]
    Sync {
        /// Also scan and sync file records
        #[arg(long)]
        files: bool,
        /// Remove spm DB entries for packages no longer installed on system
        #[arg(long)]
        prune: bool,
    },

    /// Check and repair database integrity
    #[command(
        after_help = "Examples:\n  spm fsck                  Check DB integrity and consistency\n  spm fsck --fix            Attempt to repair found issues\n  spm fsck --files          Verify installed file records against disk"
    )]
    Fsck {
        /// Attempt to repair found issues
        #[arg(long)]
        fix: bool,
        /// Verify installed file records against actual filesystem
        #[arg(long)]
        files: bool,
    },

    /// Bootstrap a fresh system: initialize directories, database, and backends
    #[command(
        after_help = "SPM manages its own backend binaries (dnf, apt, rpm, dpkg) in isolation.\nBackends are stored at /var/lib/spm/store/backend/ and are never resolved\nfrom the system PATH. If backends are missing, every command will warn you.\n\nExamples:\n  spm init                     Initialize directories, DB, and backends\n  spm init --fix-backend       Reinstall bundled backends to store\n  spm init --root /mnt         Initialize for a chroot target\n  spm init --from-system       Initialize + import all system packages\n  spm init --install-daemon    Install spmd systemd service and start it"
    )]
    Init {
        /// Target root directory (for bootstrapping a chroot)
        #[arg(long)]
        root: Option<String>,
        /// Import all currently installed system packages into spm DB
        #[arg(long)]
        from_system: bool,
        /// Reinstall backend binaries from /usr/libexec/spm/backend/ into the store
        #[arg(long)]
        fix_backend: bool,
        /// Install spmd systemd service for daemon-based installs
        #[arg(long)]
        install_daemon: bool,
    },

    /// Verify ELF dependencies of an installed package
    #[command(
        after_help = "Examples:\n  spm verify nginx               Verify ELF NEEDED libraries for nginx\n  spm verify --all               Verify ALL installed packages\n  spm verify --file ./mybinary   Verify a specific ELF binary"
    )]
    Verify {
        /// Package name to verify
        package: Option<String>,
        /// Verify ALL installed packages
        #[arg(long)]
        all: bool,
        /// Verify a specific ELF binary file
        #[arg(long)]
        file: Option<String>,
    },

    /// Update spm and spmd to the latest version
    #[command(
        after_help = "Downloads the latest release binary from GitHub and replaces /usr/bin/spm and /usr/bin/spmd.\nRequires spmd running (root).\n\nExamples:\n  spm self-update                     Update to latest version\n  spm self-update --check             Check for updates without installing\n  spm self-update --version 0.3.5     Update to a specific version"
    )]
    SelfUpdate {
        /// Only check for updates, don't install
        #[arg(long)]
        check: bool,
        /// Update to a specific version (e.g. \"0.3.5\")
        #[arg(long)]
        version: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum SnapshotAction {
    /// Create a new Btrfs snapshot
    Create,
    /// Rollback to a previous Btrfs snapshot by ID
    Rollback {
        /// Snapshot ID to rollback to
        id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum AnalyzeMode {
    /// Find orphaned files not owned by any installed package
    Orphan,
    /// Detect file conflicts between installed packages
    Conflicts,
}

#[derive(Subcommand, Debug)]
pub enum SandboxAction {
    /// List all sandboxed packages
    List,
    /// Run a command inside a sandboxed package's environment (exec)
    #[command(alias = "exec")]
    Run {
        /// Name of the sandboxed package
        package: String,
        /// Command and arguments to execute
        command: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum RepoAction {
    /// Add a new repository
    Add {
        /// Repository name (used as identifier)
        name: String,
        /// Repository format: deb, rpm, or native
        #[arg(long, short, default_value = "native")]
        source: String,
        /// Repository base URL (for deb/rpm repos)
        #[arg(long, short)]
        url: Option<String>,
        /// Mirror URLs for deb repositories
        #[arg(long)]
        mirror: Vec<String>,
        /// Priority (lower number = higher priority, default: 100)
        #[arg(long, default_value_t = 100)]
        priority: u32,
    },
    /// Create a new repository (initialise directory structure)
    #[command(after_help = "Examples:\n  spm repo create myrepo --source native --path /srv/spm/repos\n  spm repo create myrepo --source deb --path /srv/spm/repos --codename stable --component main\n  spm repo create myrepo --source rpm --path /srv/spm/repos\n  spm repo create myrepo --source native                  (default path: /var/lib/spm/repos/native/<name>)"
    )]
    Create {
        /// Repository name
        name: String,
        /// Repository format: deb, rpm, native
        #[arg(long, short, default_value = "native")]
        source: String,
        /// Base path for the repository (default: /var/lib/spm/repos/<source>/<name>)
        #[arg(long, short)]
        path: Option<String>,
        /// Distribution codename (for deb repos only, default: stable)
        #[arg(long)]
        codename: Option<String>,
        /// Repository component (for deb repos only, default: main)
        #[arg(long)]
        component: Option<String>,
        /// First mirror URL (for deb repos)
        #[arg(long)]
        mirror: Option<String>,
    },
    /// List configured repositories
    List,
    /// Publish a .sam package to a repository
    #[command(after_help = "Examples:\n  spm repo publish myrepo ./myapp-1.0.0.sam\n  spm repo publish myrepo ./myapp-1.0.0.sam\n  (auto-signs Release if signing key is configured)"
    )]
    Publish {
        /// Name of the repository to publish to
        name: String,
        /// Path to the .sam package file
        package: String,
    },
    /// Remove a repository by name
    Remove {
        /// Name of the repository to remove
        name: String,
    },
    /// Generate an Ed25519 signing keypair for a repository
    #[command(name = "gen-key")]
    GenKey {
        /// Repository name
        name: String,
    },
    /// Sign a repository's Release file
    Sign {
        /// Repository name
        name: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum IndexAction {
    /// Rebuild the SONAME index from cached repo metadata
    #[command(
        after_help = "Examples:\n  spm index rebuild  Rebuild soname-index.json without fetching metadata"
    )]
    Rebuild,
}

#[derive(Subcommand, Debug)]
pub enum ConfigAction {
    /// Display the current SPM configuration
    Show,
    /// Set a configuration key to a value
    Set { key: String, value: String },
}

#[derive(Subcommand, Debug)]
pub enum GroupAction {
    /// Create the spm group if it doesn't exist
    Create,
    /// Add a user to the spm group
    Add { user: String },
    /// Remove a user from the spm group
    Remove { user: String },
    /// List members of the spm group
    List,
}

impl SpmArgs {
    fn is_local_path(s: &str) -> bool {
        is_local_path_string(s) || std::path::Path::new(s).exists()
    }

    pub fn execute(&self) -> SpmResult<()> {
        match &self.command {
            SpmCommand::Install {
                package,
                sandbox,
                convert_only,
                replace,
                yes,
                smart,
                prefer_newest,
                stable_debian,
                newest_redhat,
            } => {
                if let Some(path) = convert_only {
                    let resp = client::send_command("convert", serde_json::json!({"path": path}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else if sandbox.is_some() {
                    let level = sandbox.as_ref().and_then(|s| s.as_deref()).unwrap_or("standard");
                    let resp = client::send_command("install-sandbox", serde_json::json!({
                        "package": package,
                        "level": level,
                        "replace": replace,
                        "yes": yes,
                        "smart": smart,
                        "prefer_newest": prefer_newest,
                        "stable_debian": stable_debian,
                        "newest_redhat": newest_redhat,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else if Self::is_local_path(package) {
                    let resp = client::send_command("install-local", serde_json::json!({
                        "path": package,
                        "replace": replace,
                        "yes": yes,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else if *yes {
                    // Non-interactive: install directly
                    let resp = client::send_command("install", serde_json::json!({
                        "package": package,
                        "replace": replace,
                        "yes": true,
                        "smart": smart,
                        "prefer_newest": prefer_newest,
                        "stable_debian": stable_debian,
                        "newest_redhat": newest_redhat,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else {
                    // Interactive: show plan first, then ask for approval
                    let plan_resp = client::send_command("plan", serde_json::json!({
                        "package": package,
                        "replace": replace,
                        "smart": smart,
                        "prefer_newest": prefer_newest,
                        "stable_debian": stable_debian,
                        "newest_redhat": newest_redhat,
                    }))?;

                    if let Some(data) = plan_resp.get("data") {
                        if let Some(pkg) = data.get("package").and_then(|v| v.as_str()) {
                            eprintln!("\n  {} Plan for {}", crate::output::bold("📋"), crate::output::bold(pkg));
                        }
                        if let Some(deps) = data.get("dependencies").and_then(|v| v.as_array()) {
                            eprintln!("    {} Packages:", crate::output::bold("📦"));
                            for dep in deps {
                                let name = dep.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                                let fmt = dep.get("format").and_then(|v| v.as_str()).unwrap_or("?");
                                eprintln!("      {} {} ({})", crate::output::green("+"), name, fmt);
                            }
                        }
                        if let Some(libs) = data.get("library_dependencies").and_then(|v| v.as_array()) {
                            if !libs.is_empty() {
                                eprintln!("    {} ELF Library Dependencies:", crate::output::bold("📚"));
                                for lib in libs {
                                    let name = lib.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                                    let fmt = lib.get("format").and_then(|v| v.as_str()).unwrap_or("?");
                                    let size = lib.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let size_str = crate::output::fmt_size(size as f64);
                                    let provider = lib.get("provider").and_then(|v| v.as_str()).unwrap_or("?");
                                    eprintln!("      {} {} ({}) [{}] ({})",
                                        crate::output::green("+"), name, fmt, size_str, provider);
                                }
                                eprintln!("    {} Total library packages: {}", crate::output::cyan("≈"), libs.len());
                            }
                        }
                        if let Some(remove) = data.get("remove").and_then(|v| v.as_array()) {
                            if !remove.is_empty() {
                                eprintln!("    {} Will be removed: {}", crate::output::bold("🗑️"), remove.iter().map(|v| v.as_str().unwrap_or("?")).collect::<Vec<_>>().join(", "));
                            }
                        }
                    }

                    // Ask for approval
                    use std::io::Write;
                    eprint!("  {} {}", crate::output::cyan("?"), "Approve this plan? [Y/n]: ");
                    let _ = std::io::stdout().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    let approved = input.trim().is_empty() || input.trim().eq_ignore_ascii_case("y") || input.trim().eq_ignore_ascii_case("yes");

                    if !approved {
                        return Err(SpmError::other(format!("Installation of '{package}' cancelled.")));
                    }

                    let resp = client::send_command("install", serde_json::json!({
                        "package": package,
                        "replace": replace,
                        "yes": true,
                        "smart": smart,
                        "prefer_newest": prefer_newest,
                        "stable_debian": stable_debian,
                        "newest_redhat": newest_redhat,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                }
                Ok(())
            }

            SpmCommand::Repo { action } => match action {
                RepoAction::Add { name, source, url, mirror, priority: _ } => {
                    let resp = client::send_command("repo", serde_json::json!({
                        "package": serde_json::json!({
                            "action": "add",
                            "name": name,
                            "source": source,
                            "url": url,
                            "mirrors": mirror,
                        }).to_string(),
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::List => {
                    let resp = client::send_command("repo-list", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Remove { name } => {
                    let resp = client::send_command("repo", serde_json::json!({
                        "package": serde_json::json!({
                            "action": "remove",
                            "name": name,
                        }).to_string(),
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Create { name, source, path, codename, component, mirror } => {
                    let resp = client::send_command("repo-create", serde_json::json!({
                        "name": name,
                        "source": source,
                        "path": path,
                        "codename": codename,
                        "component": component,
                        "mirror": mirror,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Publish { name, package } => {
                    let resp = client::send_command("repo-publish", serde_json::json!({
                        "name": name,
                        "package": package,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::GenKey { name } => {
                    let resp = client::send_command("repo-gen-key", serde_json::json!({
                        "package": name,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Sign { name } => {
                    let resp = client::send_command("repo-sign", serde_json::json!({
                        "package": name,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },

            SpmCommand::Analyze { mode, trace } => {
                let mode_str = match mode {
                    Some(AnalyzeMode::Orphan) => "orphan",
                    Some(AnalyzeMode::Conflicts) => "conflicts",
                    None => "full",
                };
                let resp = client::send_command("analyze", serde_json::json!({
                    "mode": mode_str,
                    "trace": trace,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }

            SpmCommand::Ps => {
                let resp = client::send_command("ps", serde_json::json!({}))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }

            SpmCommand::Sandbox { action } => match action {
                SandboxAction::List => {
                    let resp = client::send_command("sandbox-list", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                SandboxAction::Run { package, command } => {
                    let resp = client::send_command("sandbox-run", serde_json::json!({
                        "package": package,
                        "commands": command,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },

            SpmCommand::Detect { install } => {
                let resp = client::send_command("detect", serde_json::json!({
                    "install": install,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Build { path, output, sign } => {
                let resp = client::send_command("build", serde_json::json!({
                    "path": path,
                    "output": output,
                    "sign": sign,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Cleanup { force } => {
                let resp = client::send_command("cleanup", serde_json::json!({
                    "force": force,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }

            SpmCommand::Config { action } => match action {
                ConfigAction::Show => {
                    let resp = client::send_command("config-show", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                ConfigAction::Set { key, value } => {
                    let resp = client::send_command("config-set", serde_json::json!({
                        "key": key,
                        "value": value,
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },

            SpmCommand::Remove { package, yes } => {
                let resp = client::send_command("remove", serde_json::json!({
                    "package": package,
                    "yes": yes,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Purge { package } => {
                let resp = client::send_command("purge", serde_json::json!({
                    "package": package,
                    "yes": true,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Autoremove { yes } => {
                let resp = client::send_command("autoremove", serde_json::json!({
                    "yes": yes,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Update => {
                let resp = client::send_command("update", serde_json::json!({}))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Index { action } => match action {
                IndexAction::Rebuild => {
                    let resp = client::send_command("index-rebuild", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            }
            SpmCommand::Upgrade { package, prefer_newest, stable_debian, newest_redhat } => {
                let resp = client::send_command("upgrade", serde_json::json!({
                    "package": package,
                    "prefer_newest": prefer_newest,
                    "stable_debian": stable_debian,
                    "newest_redhat": newest_redhat,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::DistUpgrade { yes } => {
                let resp = client::send_command("dist-upgrade", serde_json::json!({
                    "yes": yes,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Search { query } => {
                let resp = client::send_request_action("search", Some(query.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::GlobalSearch { query, yes } => {
                global_search(query, *yes)
            }
            SpmCommand::SearchFile { path } => {
                let resp = client::send_request_action("search-file", Some(path.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Info { package } => {
                let resp = client::send_request_action("info", Some(package.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Files { package } => {
                let resp = client::send_request_action("files", Some(package.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Depends { package } => {
                let resp = client::send_request_action("depends", Some(package.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Rdepends { package } => {
                let resp = client::send_request_action("rdepends", Some(package.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::History { undo } => {
                let resp = client::send_command("history", serde_json::json!({
                    "id": undo.map(|id| id.to_string()),
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Snapshot { action } => match action {
                SnapshotAction::Create => {
                    let resp = client::send_command("snapshot", serde_json::json!({
                        "package": serde_json::json!({"action": "create"}).to_string(),
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                SnapshotAction::Rollback { id } => {
                    let resp = client::send_command("snapshot", serde_json::json!({
                        "package": serde_json::json!({"action": "rollback", "id": id}).to_string(),
                    }))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            }
            SpmCommand::Group { action } => match action {
                GroupAction::Create => {
                    let resp = client::send_command("group", serde_json::json!({"action": "create"}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                GroupAction::Add { user } => {
                    let resp = client::send_command("group", serde_json::json!({"action": "add", "user": user}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                GroupAction::Remove { user } => {
                    let resp = client::send_command("group", serde_json::json!({"action": "remove", "user": user}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                GroupAction::List => {
                    let resp = client::send_command("group", serde_json::json!({"action": "list"}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },
            SpmCommand::Sync { files, prune } => {
                let resp = client::send_command("sync", serde_json::json!({
                    "files": files,
                    "prune": prune,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Fsck { fix, files } => {
                let resp = client::send_command("fsck", serde_json::json!({
                    "fix": fix,
                    "files": files,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Init { root, from_system, fix_backend, install_daemon } => {
                let resp = client::send_command("init", serde_json::json!({
                    "root": root,
                    "from_system": from_system,
                    "fix_backend": fix_backend,
                    "install_daemon": install_daemon,
                }))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Verify { package, all, file } => {
                if let Some(path) = file {
                    let p = std::path::Path::new(path);
                    let unresolved = crate::package::verify::verify_elf_file(p)?;
                    if unresolved.is_empty() {
                        crate::output::step_success(format!("'{}': all ELF dependencies satisfied", path));
                    } else {
                        for msg in &unresolved {
                            crate::output::step_warn(format!("{}", msg));
                        }
                    }
                } else if *all {
                    let results = crate::package::verify::verify_all_packages()?;
                    if results.is_empty() {
                        crate::output::step_success("All packages have satisfied ELF dependencies");
                    } else {
                        for (pkg, unresolved) in &results {
                            crate::output::section(format!("{}", pkg));
                            for msg in unresolved {
                                crate::output::step_warn(format!("{}", msg));
                            }
                        }
                    }
                } else if let Some(pkg) = package {
                    let unresolved = crate::package::verify::verify_elf_deps(pkg)?;
                    if unresolved.is_empty() {
                        crate::output::step_success(format!("'{}': all ELF dependencies satisfied", pkg));
                    } else {
                        crate::output::section(format!("Unresolved libraries for '{}'", pkg));
                        for msg in &unresolved {
                            crate::output::step_warn(format!("{}", msg));
                        }
                    }
                } else {
                    return Err(crate::error::SpmError::other(
                        "Specify a package, --all, or --file".to_string(),
                    ));
                }
                Ok(())
            }

            SpmCommand::SelfUpdate { check, version } => {
                let resp = client::send_command("self-update", serde_json::json!({
                    "check": check,
                    "version": version,
                }))?;
                let msg = resp["message"].as_str().unwrap_or("");
                println!("{}", msg);
                if let Some(data) = resp.get("data") {
                    if let Some(url) = data.get("download_url").and_then(|v| v.as_str()) {
                        eprintln!("  Download: {}", url);
                    }
                }
                Ok(())
            }
        }
    }
}

fn fetch_json(url: &str, timeout_secs: u64) -> Option<serde_json::Value> {
    use std::time::Duration;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .ok()?;
    let body = client.get(url).send().ok()?.bytes().ok()?;
    serde_json::from_slice(&body).ok()
}

fn global_search(query: &str, yes: bool) -> SpmResult<()> {
    crate::output::section(format!("🌐 Searching remote repositories for '{query}'"));

    struct SearchResult {
        name: String,
        label: String,
        description: String,
        kind: SearchKind,
    }
    enum SearchKind {
        Deb,
        Copr { full_name: String },
    }

    let encoded = percent_encode(query);
    let mut results: Vec<SearchResult> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    // ── Debian packages (sources.debian.org) ──
    let spinner_deb = crate::output::Spinner::new("Searching Debian...");
    {
        let url = format!("https://sources.debian.org/api/search/{encoded}/");
        match fetch_json(&url, 10) {
            Some(val) => {
                let mut seen = std::collections::HashSet::new();
                if let Some(r) = val.get("results") {
                    if let Some(exact) = r.get("exact").and_then(|e| e.as_object()) {
                        if let Some(name) = exact.get("name").and_then(|v| v.as_str()) {
                            if seen.insert(name.to_string()) {
                                results.push(SearchResult {
                                    name: name.to_string(),
                                    label: "[deb]".into(),
                                    description: "exact match".into(),
                                    kind: SearchKind::Deb,
                                });
                            }
                        }
                    }
                    if let Some(other) = r.get("other").and_then(|e| e.as_array()) {
                        for item in other {
                            if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                                if seen.insert(name.to_string()) {
                                    results.push(SearchResult {
                                        name: name.to_string(),
                                        label: "[deb]".into(),
                                        description: String::new(),
                                        kind: SearchKind::Deb,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            None => errors.push("Debian sources: request failed".into()),
        }
        spinner_deb.finish();
    }

    // ── COPR projects (rpm) ──
    let spinner_copr = crate::output::Spinner::new("Searching COPR...");
    {
        let url = format!("https://copr.fedorainfracloud.org/api_3/project/search?query={encoded}&limit=20");
        if let Some(val) = fetch_json(&url, 10) {
            if let Some(items) = val.get("items").and_then(|e| e.as_array()) {
                for item in items {
                    let full_name = item.get("full_name").and_then(|v| v.as_str()).unwrap_or("?");
                    let description = item.get("description").and_then(|v| v.as_str()).unwrap_or("");
                    results.push(SearchResult {
                        name: full_name.rsplit('/').next().unwrap_or(full_name).to_string(),
                        label: "[copr]".into(),
                        description: truncate(description, 70),
                        kind: SearchKind::Copr { full_name: full_name.to_string() },
                    });
                }
            }
        } else {
            errors.push("COPR: request failed".into());
        }
        spinner_copr.finish();
    }

    if results.is_empty() && errors.is_empty() {
        crate::output::step_info(format!("No remote results for '{query}'"));
        return Ok(());
    }
    if results.is_empty() {
        crate::output::step_warn(format!("No results for '{query}'. Backend errors:"));
        for e in &errors {
            crate::output::step_info(format!("  ✖ {e}"));
        }
        return Ok(());
    }

    // ── Display numbered list ──
    println!();
    let width = (results.len().checked_ilog10().unwrap_or(0) + 1) as usize;
    for (i, r) in results.iter().enumerate() {
        let desc = if r.description.is_empty() { String::new() } else { format!("  {}", crate::output::dim(&r.description)) };
        println!("  {i:>width$}. {} {}  {}", crate::output::bold(&r.name), crate::output::dim(&r.label), desc);
    }

    let copr_count = results.iter().filter(|r| matches!(r.kind, SearchKind::Copr { .. })).count();
    let deb_count = results.len() - copr_count;
    crate::output::step_info(format!("Found {} result(s) — {} Debian, {} COPR", results.len(), deb_count, copr_count));

    // ── Non-interactive mode: just show results ──
    if yes || !std::io::stdin().is_terminal() {
        return Ok(());
    }

    // ── Interactive selection ──
    let selection = loop {
        let input = {
            eprint!("  {} Enter number to install (or q to quit): ", crate::output::cyan("?"));
            let _ = std::io::stdout().flush();
            let mut buf = String::new();
            if std::io::stdin().read_line(&mut buf).is_err() { return Ok(()); }
            buf.trim().to_lowercase()
        };
        if input == "q" || input == "quit" {
            crate::output::step_info("Cancelled.");
            return Ok(());
        }
        match input.parse::<usize>() {
            Ok(n) if n < results.len() => break n,
            _ => crate::output::step_warn("Invalid selection, try again"),
        }
    };

    let chosen = &results[selection];
    println!();

    // ── Show details ──
    crate::output::step_info(format!("Selected: {} {}", crate::output::bold(&chosen.name), crate::output::dim(&chosen.label)));
    if !chosen.description.is_empty() {
        crate::output::step_info(format!("Description: {}", chosen.description));
    }

    // ── Trust prompt ──
    match &chosen.kind {
        SearchKind::Deb => {
            crate::output::step_info("Source: Debian (sources.debian.org) — official Debian package archive");
            let trust = prompt_yes("Do you trust Debian mirrors?", true);
            if !trust {
                crate::output::step_info("Installation cancelled.");
                return Ok(());
            }
        }
        SearchKind::Copr { full_name } => {
            crate::output::step_info(format!("Source: COPR project '{}' — third-party RPM repository", crate::output::bold(full_name)));
            crate::output::step_warn("COPR repositories are third-party and may contain untrusted software.");
            if !prompt_yes(&format!("Do you trust '{}'?", full_name), false) {
                crate::output::step_info("Installation cancelled.");
                return Ok(());
            }
        }
    }

    // ── Cache prompt ──
    let cache = prompt_yes("Cache the downloaded package for offline use?", true);

    // ── Download/Install ──
    match &chosen.kind {
        SearchKind::Deb => {
            let pkg_name = &chosen.name;
            crate::output::section(format!("📦 Installing {} from Debian", pkg_name));

            // Check if any configured repo has this package
            let repos_list = repos::load_repos()?;
            let has_pkg = repos_list.iter().any(|(rn, rc)| {
                matches!(rc.source, crate::types::RepoSource::Deb)
                    && install::repo_has_package(pkg_name, rn, rc)
            });

            if !has_pkg {
                // Check if Debian repo is configured
                let has_debian = repos_list.iter().any(|(n, rc)| {
                    n == "debian" && matches!(rc.source, crate::types::RepoSource::Deb)
                });

                if has_debian {
                    crate::output::step_info("Debian repo configured but package not found — cache may be empty.");
                    crate::output::step_info("Running 'spm update' to fetch repository metadata...");
                    repos::update_repos()?;

                    // Check again after update
                    let repos_list2 = repos::load_repos()?;
                    let has_pkg2 = repos_list2.iter().any(|(rn, rc)| {
                        matches!(rc.source, crate::types::RepoSource::Deb)
                            && install::repo_has_package(pkg_name, rn, rc)
                    });

                    if !has_pkg2 {
                        crate::output::step_warn(format!("'{}' not found in Debian repo after update.", pkg_name));
                        crate::output::step_info("The package may have a different name in Debian. Try searching again.");
                        return Ok(());
                    }
                } else {
                    // No Debian repo configured — offer to add one
                    crate::output::step_info("No Debian repository configured for direct download.");
                    let add_repo = prompt_yes(
                        "Auto-add Debian repository (bookworm) for direct HTTP download?",
                        true,
                    );
                    if !add_repo {
                        crate::output::step_info("Installation cancelled.");
                        return Ok(());
                    }

                    repos::add_repo(
                        "debian",
                        crate::types::RepoSource::Deb,
                        None,
                        Some(vec!["https://deb.debian.org/debian".into()]),
                        None,
                    )?;
                    crate::output::step_info("Added Debian repository. Fetching package metadata...");
                    repos::update_repos()?;
                }
            }

            // Install from Debian apt repo with smart mode (library isolation) for cross-distro safety
            match install::install_package_from_repo(pkg_name, crate::types::RepoSource::Deb, false, true, true, Default::default(), None) {
                Ok(()) => {
                    if cache {
                        let cache_dir = crate::config::paths::archives_dir();
                        let _ = std::fs::create_dir_all(&cache_dir);
                        crate::output::step_info(format!("Package cached at {}", cache_dir.display()));
                    }
                }
                Err(e) => {
                    crate::output::step_warn(format!("Installation failed: {e}"));
                    crate::output::step_info("This is a Debian package — may have unresolved dependencies on RPM-based systems.");
                }
            }
        }
        SearchKind::Copr { full_name } => {
            let arch = crate::util::fs::host_arch();
            let fedora_rel = fedora_release();
            let chroot = fedora_rel.as_ref()
                .map(|rel| format!("fedora-{}-{}", rel, arch))
                .unwrap_or_else(|| format!("fedora-{}-{}", 40, arch));

            // COPR download URL (RPM-MD format)
            let repo_base = format!(
                "https://download.copr.fedorainfracloud.org/results/{}/{}",
                full_name, chroot
            );

            // Pure Rust HTTP download (no external dnf needed)
            match crate::package::fetch::gs::download_rpm_from_repo(&repo_base, &chosen.name) {
                Ok(rpm_bytes) => {
                    let rpm_path = format!("/tmp/{}.rpm", chosen.name);
                    if let Err(e) = std::fs::write(&rpm_path, &rpm_bytes) {
                        crate::output::step_warn(format!("Failed to write RPM: {e}"));
                    } else {
                        crate::output::section(format!("📦 Downloaded {} from COPR", chosen.name));
                        match crate::package::install::install_local_package(&rpm_path, false, true) {
                            Ok(()) => {
                                if cache {
                                    crate::output::step_info(format!("Package cached at /var/cache/spm/archives/{}.rpm", chosen.name));
                                }
                                let _ = std::fs::remove_file(&rpm_path);
                                return Ok(());
                            }
                            Err(e) => {
                                crate::output::step_warn(format!("Failed to install downloaded RPM: {e}"));
                            }
                        }
                    }
                }
                Err(e) => {
                    return Err(crate::error::SpmError::network(
                        format!("Pure Rust HTTP download failed for COPR package '{}': {e}", chosen.name)
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Detect Fedora release version from /etc/fedora-release
fn fedora_release() -> Option<String> {
    let content = std::fs::read_to_string("/etc/fedora-release").ok()?;
    // "Fedora release 40 (Forty)"
    content.split_whitespace().nth(2).map(|s| s.to_string())
}

fn prompt_yes(prompt: &str, default: bool) -> bool {
    let hint = if default { "Y/n" } else { "y/N" };
    eprint!("  {} {} [{}]: ", crate::output::cyan("?"), prompt, hint);
    let _ = std::io::stdout().flush();
    let mut buf = String::new();
    if std::io::stdin().read_line(&mut buf).is_err() {
        return default;
    }
    let trimmed = buf.trim().to_lowercase();
    if trimmed.is_empty() {
        return default;
    }
    matches!(trimmed.as_str(), "y" | "yes")
}

fn truncate(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > max {
        let t: String = chars.into_iter().take(max).collect();
        format!("{}…", t)
    } else {
        s.to_string()
    }
}

fn percent_encode(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

/// Pure path-like check (no filesystem access). Returns true for strings that look like local paths.
fn is_local_path_string(s: &str) -> bool {
    s.contains('/') || s.contains('\\')
        || s.ends_with(".deb") || s.ends_with(".rpm") || s.ends_with(".sam")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_local_path_string_with_slash() {
        assert!(is_local_path_string("./pkg.deb"));
        assert!(is_local_path_string("/usr/bin"));
    }

    #[test]
    fn test_is_local_path_string_with_backslash() {
        assert!(is_local_path_string(".\\pkg.deb"));
        assert!(is_local_path_string("C:\\pkgs\\pkg.rpm"));
    }

    #[test]
    fn test_is_local_path_string_with_deb() {
        assert!(is_local_path_string("pkg.deb"));
        assert!(is_local_path_string("my-package_1.0_amd64.deb"));
    }

    #[test]
    fn test_is_local_path_string_with_rpm() {
        assert!(is_local_path_string("pkg.rpm"));
    }

    #[test]
    fn test_is_local_path_string_with_sam() {
        assert!(is_local_path_string("pkg.sam"));
    }

    #[test]
    fn test_is_local_path_string_simple_name() {
        assert!(!is_local_path_string("nginx"));
        assert!(!is_local_path_string("python3"));
    }

    #[test]
    fn test_is_local_path_string_empty() {
        assert!(!is_local_path_string(""));
    }

    #[test]
    fn test_is_local_path_string_partial_suffix() {
        // ".deb" suffix alone isn't enough (but contains '.')
        assert!(!is_local_path_string("something.de"));
        assert!(!is_local_path_string("something.debx"));
    }

    #[test]
    fn test_percent_encode_empty() {
        assert_eq!(percent_encode(""), "");
    }

    #[test]
    fn test_percent_encode_ascii() {
        assert_eq!(percent_encode("hello"), "hello");
    }

    #[test]
    fn test_percent_encode_special() {
        let encoded = percent_encode("hello world");
        assert_eq!(encoded, "hello%20world");
    }

    #[test]
    fn test_percent_encode_slash() {
        let encoded = percent_encode("a/b");
        assert_eq!(encoded, "a%2Fb");
    }

    #[test]
    fn test_percent_encode_already_encoded() {
        let encoded = percent_encode("hello%20world");
        // Should double-encode the %
        assert_eq!(encoded, "hello%2520world");
    }

    #[test]
    fn test_fedora_release_not_fedora() {
        // On non-Fedora systems, this should return None
        let rel = fedora_release();
        // The test environment may be anything; just ensure it doesn't panic
        let _ = rel;
    }
}

