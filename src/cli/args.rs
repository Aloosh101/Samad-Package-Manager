// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Write};

use crate::cli::client;
use crate::error::{SpmError, SpmResult};

#[derive(Parser, Debug)]
#[command(name = "spm", version = env!("CARGO_PKG_VERSION"), about = "Samad Package Manager")]
pub struct SpmArgs {
    /// Color policy; auto respects NO_COLOR, TERM=dumb and redirected output
    #[arg(long, global = true, value_enum, default_value = "auto")]
    pub color: crate::output::ColorMode,
    #[command(subcommand)]
    pub command: SpmCommand,
}

#[derive(Subcommand, Debug)]
pub enum SpmCommand {
    /// Inspect and explicitly authorize private package lifecycle compatibility
    Scripts {
        #[command(subcommand)]
        command: super::scripts::ScriptCommand,
    },
    /// Inspect durable guardian and filesystem recovery records
    GuardStatus { id: Option<String> },
    /// Acknowledge manual reconciliation; retains recovery evidence and backups
    GuardRepair {
        id: Option<String>,
        #[arg(long, conflicts_with = "guardian_journal")]
        normal_journal: bool,
        #[arg(long, conflicts_with = "normal_journal")]
        guardian_journal: bool,
        #[arg(long)]
        note: String,
        #[arg(long)]
        acknowledge_reconciled: bool,
    },
    /// Inspect or explicitly recover durable native maintainer actions (root)
    NativeActions {
        #[arg(long, conflicts_with = "acknowledge")]
        retry: Option<String>,
        /// Acknowledge only after manually reconciling the recorded effects
        #[arg(long, requires = "note")]
        acknowledge: Option<String>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Attach to a user-started frozen external transaction; never launches it
    GuardAttach {
        /// Observe an externally started retained systemd service invocation
        #[arg(long)]
        unit: Option<String>,
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        cgroup: std::path::PathBuf,
        #[arg(long)]
        plan: std::path::PathBuf,
        /// Confirm this transaction has not begun mutation
        #[arg(long)]
        before_mutation: bool,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Retired launch interface: returns a migration error without executing a manager
    Guard {
        /// JSON object with packages and normalized absolute files arrays
        #[arg(long)]
        plan: String,
        #[arg(short = 'y', long)]
        yes: bool,
        /// Legacy command (never executed)
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Generate shell completion definitions without connecting to spmd
    Completions { shell: clap_complete::Shell },
    /// Install applications with a reviewed environment plan, or explicitly into the host (i)
    #[command(
        alias = "i",
        after_help = "Examples:\n  sudo spm install blender kate       Review application environments\n  sudo spm install blender --repo fedora  Select and save a channel\n  sudo spm install --system nginx      Install a host service\n  sudo spm install --resource-limits 2048,200,256 blender\n  sudo spm install ./pkg.deb           Install a local archive (legacy path)\n  sudo spm install ./pkg.deb --allow-unsigned-local  Review an exact missing-signature exception\n\nDefault system repository installs use application environments. Normal permissions retain user access.\nStable preference means repository priority, not a guarantee of stability. Inspect source/build details.\nLegacy sandbox/smart/local/replacement modes use separate paths. -y cannot override known vulnerable builds."
    )]
    Install {
        /// Accept a missing local DEB/RPM signature for these exact bytes (typed warning; -y cannot consent)
        #[arg(long)]
        allow_unsigned_local: bool,
        /// Execute unsupported scripts from this local DEB as uncontained host root (typed warning)
        #[arg(long,requires_all=["system","acknowledge_system_risk"])]
        allow_host_script: bool,
        /// Acknowledge that a host script can damage the system and cannot be reliably rolled back
        #[arg(long, requires = "allow_host_script")]
        acknowledge_system_risk: bool,
        /// Select an enabled repository/channel and save it for later upgrades
        #[arg(long)]
        repo: Option<String>,
        /// Use authenticated cached metadata without refreshing repository mirrors
        #[arg(long)]
        no_refresh: bool,
        /// Package name or path to a local .deb/.rpm/.sam file
        package: String,
        /// Additional applications (uses environment planning)
        additional_packages: Vec<String>,
        /// Analyze dependencies and recommend an application environment
        #[arg(long)]
        auto_environment: bool,
        /// Per-application limits: MEMORY_MIB,CPU_PERCENT,TASKS (no limits by default)
        #[arg(long)]
        resource_limits: Option<String>,
        /// Install into the host filesystem using the existing native transaction path
        #[arg(long)]
        system: bool,
        /// Sandbox the installation (full, standard, or strict)
        #[arg(long)]
        sandbox: Option<Option<String>>,
        /// Convert a binary package to .sam format without installing
        #[arg(long)]
        convert_only: Option<String>,
        /// Remove conflicting packages automatically
        #[arg(long)]
        replace: bool,
        /// Accept ordinary recommendations; known-vulnerable builds remain blocked
        #[arg(long, short = 'y')]
        yes: bool,
        /// Isolate library files (.so) in store, set RPATH instead of symlinking to FHS
        #[arg(long)]
        smart: bool,
    },

    /// Remove a package (r)
    #[command(
        alias = "r",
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
    #[command(
        alias = "p",
        after_help = "Examples:\n  spm purge nginx          Remove nginx including config files"
    )]
    Purge {
        /// Name of the package to purge
        package: String,
        /// Approve the displayed removal plan without an interactive prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Remove orphaned packages (no other package depends on them)
    #[command(
        name = "autoremove",
        after_help = "Examples:\n  spm autoremove               Remove orphaned packages (interactive)\n  spm autoremove -y            Remove orphaned packages (non-interactive)"
    )]
    Autoremove {
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Fetch the latest repository metadata from all sources (u)
    #[command(
        alias = "u",
        after_help = "Examples:\n  sudo spm update                Refresh enabled repositories\n  spm update --watch             Reattach to your update\n  spm update --status            Inspect operation state\n  spm update --cancel            Request cancellation\n  sudo spm update --force        Cancel and restart safely"
    )]
    Update {
        /// Reattach to the current or most recent update in this daemon session
        #[arg(long, conflicts_with_all = ["cancel", "force", "status"])]
        watch: bool,
        /// Request cancellation of the current update
        #[arg(long, conflicts_with_all = ["force", "status"])]
        cancel: bool,
        /// Show the update ID, owner, elapsed time, and state
        #[arg(long, conflicts_with = "force")]
        status: bool,
        /// Cancel the previous update, wait for its lock, and start a fresh update
        #[arg(long)]
        force: bool,
    },

    /// Upgrade all packages (or a single package) to the latest version (upg)
    #[command(
        alias = "upg",
        after_help = "Examples:\n  sudo spm upgrade                       Upgrade within saved application sources\n  sudo spm upgrade blender               Upgrade blender within its saved source\n  sudo spm upgrade blender --repo fedora  Review an explicit channel change\n\nUnavailable saved sources fail visibly; priorities do not silently move installed applications."
    )]
    Upgrade {
        /// Explicitly switch one application to another repository/channel (reviewed plan)
        #[arg(long, requires = "package")]
        repo: Option<String>,
        /// Optional package name to upgrade (omit to upgrade all)
        package: Option<String>,
    },

    /// Perform a full distribution upgrade (upgrade all + remove obsoletes + remove orphans)
    #[command(
        name = "dist-upgrade",
        after_help = "Examples:\n  spm dist-upgrade            Full distribution upgrade (interactive)\n  spm dist-upgrade -y         Full distribution upgrade (non-interactive)"
    )]
    DistUpgrade {
        /// Assume yes to all prompts (non-interactive)
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Search configured repositories for packages (s)
    #[command(
        alias = "s",
        after_help = "Examples:\n  spm search nginx         Search repos for nginx\n  spm search lib           Search for 'lib' packages"
    )]
    Search {
        /// Package name or search pattern
        query: String,
    },

    /// Discover public package hints; configure a trusted repository before installation (gs)
    #[command(
        alias = "gs",
        name = "global-search",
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
    #[command(
        name = "search-file",
        after_help = "Examples:\n  spm search-file /usr/bin/figlet    Find which package owns figlet\n  spm search-file /etc/nginx/nginx.conf"
    )]
    SearchFile {
        /// Path to search for
        path: String,
    },

    /// Show detailed information about an installed package (show)
    #[command(
        alias = "show",
        after_help = "Examples:\n  spm info nginx           Show details about installed nginx\n  spm info figlet          Show package metadata"
    )]
    Info {
        /// Name of the installed package
        package: String,
    },

    /// List files owned by an installed package (ls)
    #[command(
        alias = "ls",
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

    /// Manage application environments and legacy sandboxed packages
    Sandbox {
        #[command(subcommand)]
        action: SandboxAction,
    },

    /// Diagnose, enable, configure and manage package repositories (repository)
    #[command(
        alias = "repository",
        after_help = "Examples:\n  spm repo add debian --source deb --mirror http://deb.debian.org/debian\n  spm repo doctor                Diagnose trusted caches and mirrors\n  sudo spm repo doctor --fix     Attempt supported repository repairs\n  sudo spm repo enable fedora    Enable an existing repository\n  spm repo list\n  spm repo remove myrepo\n  spm repo gen-key myrepo         Generate Ed25519 signing key\n  spm repo sign myrepo            Sign Release file with key"
    )]
    Repo {
        #[command(subcommand)]
        action: RepoAction,
    },

    /// Rebuild the SONAME index from cached repo metadata
    #[command(
        after_help = "Examples:\n  spm index rebuild     Rebuild soname-index.json from cached metadata"
    )]
    Index {
        #[command(subcommand)]
        action: IndexAction,
    },

    /// Detect hardware and suggest drivers
    #[command(
        after_help = "Examples:\n  spm detect                 Detect GPU and suggest drivers\n  spm detect --install       Detect and install suggested drivers\n  spm detect --kernel        Show installed kernel version"
    )]
    Detect {
        /// Install suggested driver packages automatically
        #[arg(long)]
        install: bool,
    },

    /// Build a .sam package from source (b)
    #[command(
        alias = "b",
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

    /// Discover external applications without consulting system package databases
    #[command(
        after_help = "Examples:\n  spm sync                     Discover accessible system and own-user application paths\n  sudo spm sync                Discover system paths only\n  spm sync --path ~/Applications\n  spm sync --list              List saved observations without scanning\n  spm sync --prune             Remove missing observation records only\n\nDiscovery never executes applications, claims file ownership, satisfies dependencies or installs packages."
    )]
    Sync {
        /// Additional absolute directories to inspect (no directory-symlink traversal)
        #[arg(long = "path")]
        paths: Vec<std::path::PathBuf>,
        /// List saved observations without scanning
        #[arg(long, conflicts_with_all = ["paths", "prune"])]
        list: bool,
        /// Remove missing observation records only, after a complete scan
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

    /// Initialize SPM directories, database and optional daemon service
    #[command(
        after_help = "SPM reads and verifies repository metadata and archives natively.\n\nExamples:\n  sudo spm init                   Initialize directories and database\n  sudo spm init --root /mnt        Initialize an alternate root\n  sudo spm init --from-system      Discover external system applications\n  sudo spm init --install-daemon   Install and start the daemon service\n\n--fix-backend is retained only to report that the former repair path is unsupported."
    )]
    Init {
        /// Target root directory (for bootstrapping a chroot)
        #[arg(long)]
        root: Option<String>,
        /// Discover external system applications (no package database import)
        #[arg(long)]
        from_system: bool,
        /// Retired compatibility option: reports an unsupported operation
        #[arg(long, hide = true)]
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

    /// Update the matching five-binary SPM bundle
    #[command(
        after_help = "Downloads a matching five-binary release from Aloosh101/Samad-Package-Manager and replaces the trusted installation bundle.\nRequires spmd running (root).\n\nExamples:\n  spm self-update                     Update to latest version\n  spm self-update --check             Check for updates without installing\n  spm self-update --version 0.4.1     Update to a specific version"
    )]
    SelfUpdate {
        /// Only check for updates, don't install
        #[arg(long)]
        check: bool,
        /// Update to a specific version (e.g. \"0.3.7\")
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

#[derive(clap::ValueEnum, Debug, Clone, Copy)]
pub enum ApplicationScope {
    User,
    System,
}

#[derive(Subcommand, Debug)]
pub enum SandboxAction {
    /// Restore a retained generation (see details for its identity)
    Rollback { package: String, generation: String },
    /// Finish a recorded incomplete environment activation
    Repair { package: String },
    /// List all sandboxed packages
    List,
    /// Run a command inside a sandboxed package's environment (exec)
    #[command(alias = "exec")]
    Run {
        /// Name of the sandboxed package
        package: String,
        /// Select an exact application scope
        #[arg(long, value_enum)]
        scope: Option<ApplicationScope>,
        /// Command and arguments to execute
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum RepoAction {
    /// Import an OpenPGP key after checking its full publisher fingerprint
    TrustKey {
        name: String,
        path: String,
        #[arg(long)]
        fingerprint: String,
    },
    /// Diagnose repository configuration, trusted metadata, and mirrors
    Doctor {
        /// Recover interrupted legacy configuration; preserve explicit disables
        #[arg(long)]
        fix: bool,
        /// Inspect configuration and cache without network requests
        #[arg(long)]
        offline: bool,
    },
    /// Set channel priority (smaller number wins for new selections)
    Priority { name: String, value: u32 },
    /// Enable a configured repository
    Enable { name: String },
    /// Disable a repository without deleting its configuration
    Disable { name: String },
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
    #[command(
        after_help = "Examples:\n  spm repo create myrepo --source native --path /srv/spm/repos\n  spm repo create myrepo --source deb --path /srv/spm/repos --codename stable --component main\n  spm repo create myrepo --source rpm --path /srv/spm/repos\n  spm repo create myrepo --source native                  (default path: /var/lib/spm/repos/native/<name>)"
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
    #[command(
        after_help = "Examples:\n  spm repo publish myrepo ./myapp-1.0.0.sam\n  spm repo publish myrepo ./myapp-1.0.0.sam\n  (auto-signs Release if signing key is configured)"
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
        crate::output::set_color_mode(self.color);
        match &self.command {
            SpmCommand::NativeActions {
                retry,
                acknowledge,
                note,
            } => crate::package::compatibility::action_recovery(
                retry.as_deref(),
                acknowledge.as_deref(),
                note.as_deref(),
            ),
            SpmCommand::Scripts { command } => super::scripts::execute(command),
            SpmCommand::GuardAttach {
                pid,
                cgroup,
                plan,
                before_mutation,
                yes,
                unit,
            } => crate::cli::guardian::attach(
                *pid,
                cgroup,
                plan,
                *before_mutation,
                *yes,
                unit.as_deref(),
            ),
            SpmCommand::GuardStatus { id } => crate::cli::guardian::status(id.as_deref()),
            SpmCommand::GuardRepair {
                id,
                normal_journal,
                guardian_journal,
                note,
                acknowledge_reconciled,
            } => crate::cli::guardian::repair(
                id.as_deref(),
                *normal_journal,
                *guardian_journal,
                note,
                *acknowledge_reconciled,
            ),
            SpmCommand::Guard { plan, yes, command } => crate::cli::guardian::run(
                std::path::Path::new(plan),
                std::path::Path::new(&command[0]),
                &command[1..],
                *yes,
            ),
            SpmCommand::Completions { shell } => {
                use clap::CommandFactory;
                clap_complete::generate(
                    *shell,
                    &mut Self::command(),
                    "spm",
                    &mut std::io::stdout(),
                );
                Ok(())
            }
            SpmCommand::Install {
                no_refresh,
                allow_unsigned_local,
                allow_host_script,
                acknowledge_system_risk: _,
                package,
                additional_packages,
                auto_environment,
                resource_limits,
                system,
                sandbox,
                convert_only,
                replace,
                yes,
                smart,
                repo,
            } => {
                if *allow_host_script
                    && (!Self::is_local_path(package)
                        || *auto_environment
                        || !additional_packages.is_empty()
                        || sandbox.is_some()
                        || *smart
                        || *replace
                        || convert_only.is_some()
                        || repo.is_some()
                        || resource_limits.is_some())
                {
                    return Err(SpmError::other("--allow-host-script requires one local DEB, --system and --acknowledge-system-risk; replacement and other install modes are not supported"));
                }
                if *allow_unsigned_local
                    && (!Self::is_local_path(package)
                        || *auto_environment
                        || !additional_packages.is_empty()
                        || sandbox.is_some()
                        || *smart
                        || *replace
                        || convert_only.is_some()
                        || repo.is_some()
                        || resource_limits.is_some())
                {
                    return Err(SpmError::other("--allow-unsigned-local requires one local .deb/.rpm archive and cannot be combined with repository/environment/sandbox/conversion/replacement modes"));
                }
                let local_path = if Self::is_local_path(package) {
                    Some(super::local_archive::resolve(package)?)
                } else {
                    None
                };
                if repo.is_some()
                    && (*system
                        || sandbox.is_some()
                        || *smart
                        || *replace
                        || convert_only.is_some()
                        || Self::is_local_path(package))
                {
                    return Err(SpmError::other("--repo requires an application environment; host/local/legacy migration must be explicit"));
                }
                if *system && (sandbox.is_some() || *smart || convert_only.is_some()) {
                    return Err(SpmError::other(
                        "--system cannot be combined with another install mode",
                    ));
                }
                let default_environment = unsafe { libc::geteuid() } == 0
                    && !*system
                    && sandbox.is_none()
                    && convert_only.is_none()
                    && !Self::is_local_path(package)
                    && !*smart
                    && !*replace;
                if *auto_environment
                    || resource_limits.is_some()
                    || !additional_packages.is_empty()
                    || default_environment
                    || repo.is_some()
                {
                    if *system || sandbox.is_some() || convert_only.is_some() || *smart || *replace
                    {
                        return Err(SpmError::other(
                            "Environment planning cannot be combined with legacy install modes",
                        ));
                    }
                    let mut names = vec![package.clone()];
                    names.extend(additional_packages.clone());
                    return install_environment_batch(
                        &names,
                        *yes,
                        resource_limits.as_deref(),
                        repo.as_deref(),
                        *no_refresh,
                    );
                }
                if let Some(path) = convert_only {
                    let resp = client::send_command("convert", serde_json::json!({"path": path}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else if sandbox.is_some() {
                    let level = sandbox
                        .as_ref()
                        .and_then(|s| s.as_deref())
                        .unwrap_or("standard");
                    let resp = client::send_command(
                        "install-sandbox",
                        serde_json::json!({
                            "package": local_path.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| package.clone()),
                            "level": level,
                            "replace": replace,
                            "yes": yes,
                            "smart": smart,
                            "repo": repo,
                            "no_refresh": no_refresh,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else if Self::is_local_path(package) {
                    let path = local_path
                        .as_ref()
                        .ok_or_else(|| SpmError::other("Missing local archive path"))?;
                    let unsigned_sha256 = if *allow_unsigned_local {
                        Some(super::local_archive::consent(path)?)
                    } else {
                        None
                    };
                    let host_script_consent = if *allow_host_script {
                        Some(super::local_archive::host_consent(path)?)
                    } else {
                        None
                    };
                    let resp = client::send_command(
                        "install-local",
                        serde_json::json!({
                            "path": path,
                            "unsigned_sha256": unsigned_sha256,
                            "host_script_consent": host_script_consent,
                            "system": system,
                            "replace": replace,
                            "yes": yes,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else if *yes {
                    // Non-interactive: install directly
                    let resp = client::send_command(
                        "install",
                        serde_json::json!({
                            "package": package,
                            "replace": replace,
                            "yes": true,
                            "smart": smart,
                            "repo": repo,
                            "no_refresh": no_refresh,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                } else {
                    // Interactive: show plan first, then ask for approval
                    let plan_resp = client::send_command(
                        "plan",
                        serde_json::json!({
                            "package": package,
                            "replace": replace,
                            "smart": smart,
                            "repo": repo,
                            "no_refresh": no_refresh,
                        }),
                    )?;

                    if let Some(data) = plan_resp.get("data") {
                        if let Some(pkg) = data.get("package").and_then(|v| v.as_str()) {
                            eprintln!(
                                "\n  {} Plan for {}",
                                crate::output::bold("📋"),
                                crate::output::bold(pkg)
                            );
                        }
                        if let Some(deps) = data.get("dependencies").and_then(|v| v.as_array()) {
                            eprintln!("    {} Packages:", crate::output::bold("📦"));
                            for dep in deps {
                                let name = dep.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                                let fmt = dep.get("format").and_then(|v| v.as_str()).unwrap_or("?");
                                eprintln!("      {} {} ({})", crate::output::green("+"), name, fmt);
                            }
                        }
                        if let Some(libs) =
                            data.get("library_dependencies").and_then(|v| v.as_array())
                        {
                            if !libs.is_empty() {
                                eprintln!(
                                    "    {} ELF Library Dependencies:",
                                    crate::output::bold("📚")
                                );
                                for lib in libs {
                                    let name =
                                        lib.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                                    let fmt =
                                        lib.get("format").and_then(|v| v.as_str()).unwrap_or("?");
                                    let size =
                                        lib.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let size_str = crate::output::fmt_size(size as f64);
                                    let provider =
                                        lib.get("provider").and_then(|v| v.as_str()).unwrap_or("?");
                                    eprintln!(
                                        "      {} {} ({}) [{}] ({})",
                                        crate::output::green("+"),
                                        name,
                                        fmt,
                                        size_str,
                                        provider
                                    );
                                }
                                eprintln!(
                                    "    {} Total library packages: {}",
                                    crate::output::cyan("≈"),
                                    libs.len()
                                );
                            }
                        }
                        if let Some(remove) = data.get("remove").and_then(|v| v.as_array()) {
                            if !remove.is_empty() {
                                eprintln!(
                                    "    {} Will be removed: {}",
                                    crate::output::bold("🗑️"),
                                    remove
                                        .iter()
                                        .map(|v| v.as_str().unwrap_or("?"))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                );
                            }
                        }
                    }

                    // Ask for approval
                    use std::io::Write;
                    eprint!("  {} Approve this plan? [Y/n]: ", crate::output::cyan("?"));
                    let _ = std::io::stdout().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    let approved = input.trim().is_empty()
                        || input.trim().eq_ignore_ascii_case("y")
                        || input.trim().eq_ignore_ascii_case("yes");

                    if !approved {
                        return Err(SpmError::other(format!(
                            "Installation of '{package}' cancelled."
                        )));
                    }

                    let resp = client::send_command(
                        "install",
                        serde_json::json!({
                            "package": package,
                            "replace": replace,
                            "yes": true,
                            "smart": smart,
                            "repo": repo,
                            "no_refresh": no_refresh,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                }
                Ok(())
            }

            SpmCommand::Repo { action } => match action {
                RepoAction::Priority { name, value } => {
                    let response = client::send_command(
                        "repo-priority",
                        serde_json::json!({"name": name, "priority": value}),
                    )?;
                    println!("{}", response["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::TrustKey {
                    name,
                    path,
                    fingerprint,
                } => {
                    let path = std::fs::canonicalize(path)?;
                    let resp = client::send_command(
                        "repo-trust-key",
                        serde_json::json!({"name": name, "path": path, "fingerprint": fingerprint}),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Doctor { fix, offline } => {
                    let resp = client::send_command(
                        "repo-doctor",
                        serde_json::json!({"fix": fix, "offline": offline}),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Enable { name } | RepoAction::Disable { name } => {
                    let enabled = matches!(action, RepoAction::Enable { .. });
                    let resp = client::send_command(
                        "repo-toggle",
                        serde_json::json!({"name": name, "enabled": enabled}),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Add {
                    name,
                    source,
                    url,
                    mirror,
                    priority: _,
                } => {
                    let resp = client::send_command(
                        "repo",
                        serde_json::json!({
                            "package": serde_json::json!({
                                "action": "add",
                                "name": name,
                                "source": source,
                                "url": url,
                                "mirrors": mirror,
                            }).to_string(),
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::List => {
                    let resp = client::send_command("repo-list", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Remove { name } => {
                    let resp = client::send_command(
                        "repo",
                        serde_json::json!({
                            "package": serde_json::json!({
                                "action": "remove",
                                "name": name,
                            }).to_string(),
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Create {
                    name,
                    source,
                    path,
                    codename,
                    component,
                    mirror,
                } => {
                    let resp = client::send_command(
                        "repo-create",
                        serde_json::json!({
                            "name": name,
                            "source": source,
                            "path": path,
                            "codename": codename,
                            "component": component,
                            "mirror": mirror,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Publish { name, package } => {
                    let resp = client::send_command(
                        "repo-publish",
                        serde_json::json!({
                            "name": name,
                            "package": package,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::GenKey { name } => {
                    let resp = client::send_command(
                        "repo-gen-key",
                        serde_json::json!({
                            "package": name,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                RepoAction::Sign { name } => {
                    let resp = client::send_command(
                        "repo-sign",
                        serde_json::json!({
                            "package": name,
                        }),
                    )?;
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
                let resp = client::send_command(
                    "analyze",
                    serde_json::json!({
                        "mode": mode_str,
                        "trace": trace,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }

            SpmCommand::Ps => {
                let resp = client::send_command("ps", serde_json::json!({}))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }

            SpmCommand::Sandbox { action } => match action {
                SandboxAction::Rollback {
                    package,
                    generation,
                } => {
                    let response = client::send_command(
                        "environment-rollback",
                        serde_json::json!({"package": package, "generation": generation}),
                    )?;
                    println!("{}", response["message"].as_str().unwrap_or(""));
                    if response["data"]["success"].as_bool() == Some(false) {
                        return Err(SpmError::other("Environment rollback did not complete"));
                    }
                    Ok(())
                }
                SandboxAction::Repair { package } => {
                    let response = client::send_command(
                        "environment-repair",
                        serde_json::json!({"package": package}),
                    )?;
                    println!("{}", response["message"].as_str().unwrap_or(""));
                    if response["data"]["success"].as_bool() == Some(false) {
                        return Err(SpmError::other("Environment repair did not complete"));
                    }
                    Ok(())
                }
                SandboxAction::List => {
                    let resp = client::send_command("sandbox-list", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                SandboxAction::Run { package, command, scope } => {
                    let scope = scope.map(|value| match value {
                        ApplicationScope::User => crate::package::environment::scope::InstallScope::User { uid: unsafe { libc::getuid() } },
                        ApplicationScope::System => crate::package::environment::scope::InstallScope::System,
                    });
                    crate::sandbox::run_in_sandbox_scoped(package, command, scope)
                }
            },

            SpmCommand::Detect { install } => {
                let resp = client::send_command(
                    "detect",
                    serde_json::json!({
                        "install": install,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Build { path, output, sign } => {
                let resp = client::send_command(
                    "build",
                    serde_json::json!({
                        "path": path,
                        "output": output,
                        "sign": sign,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Cleanup { force } => {
                let resp = client::send_command(
                    "cleanup",
                    serde_json::json!({
                        "force": force,
                    }),
                )?;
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
                    let resp = client::send_command(
                        "config-set",
                        serde_json::json!({
                            "key": key,
                            "value": value,
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },

            SpmCommand::Remove { package, yes } => removal_with_review(package, false, *yes),
            SpmCommand::Purge { package, yes } => removal_with_review(package, true, *yes),
            SpmCommand::Autoremove { yes } => {
                let resp = client::send_command(
                    "autoremove",
                    serde_json::json!({
                        "yes": yes,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Update {
                watch,
                cancel,
                force,
                status,
            } => {
                let action = if *watch {
                    "update-watch"
                } else if *cancel {
                    "update-cancel"
                } else if *status {
                    "update-status"
                } else {
                    "update"
                };
                let resp = client::send_command(
                    action,
                    serde_json::json!({"force": force, "owner_uid": std::env::var("SUDO_UID").ok().and_then(|uid| uid.parse::<u32>().ok())}),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Index { action } => match action {
                IndexAction::Rebuild => {
                    let resp = client::send_command("index-rebuild", serde_json::json!({}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },
            SpmCommand::Upgrade { package, repo } => {
                if let Some(repository) = repo {
                    let name = package
                        .as_ref()
                        .ok_or_else(|| SpmError::other("--repo requires one application name"))?;
                    return install_environment_batch(
                        std::slice::from_ref(name),
                        false,
                        None,
                        Some(repository),
                        false,
                    );
                }
                let resp = client::send_command(
                    "upgrade",
                    serde_json::json!({
                        "package": package,
                        "repo": repo,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::DistUpgrade { yes } => {
                let resp = client::send_command(
                    "dist-upgrade",
                    serde_json::json!({
                        "yes": yes,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Search { query } => {
                let resp = client::send_request_action("search", Some(query.clone()))?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::GlobalSearch { query, yes } => global_search(query, *yes),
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
                let resp = client::send_command(
                    "history",
                    serde_json::json!({
                        "id": undo.map(|id| id.to_string()),
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Snapshot { action } => match action {
                SnapshotAction::Create => {
                    let resp = client::send_command(
                        "snapshot",
                        serde_json::json!({
                            "package": serde_json::json!({"action": "create"}).to_string(),
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                SnapshotAction::Rollback { id } => {
                    let resp = client::send_command(
                        "snapshot",
                        serde_json::json!({
                            "package": serde_json::json!({"action": "rollback", "id": id}).to_string(),
                        }),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },
            SpmCommand::Group { action } => match action {
                GroupAction::Create => {
                    let resp =
                        client::send_command("group", serde_json::json!({"action": "create"}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                GroupAction::Add { user } => {
                    let resp = client::send_command(
                        "group",
                        serde_json::json!({"action": "add", "user": user}),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                GroupAction::Remove { user } => {
                    let resp = client::send_command(
                        "group",
                        serde_json::json!({"action": "remove", "user": user}),
                    )?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
                GroupAction::List => {
                    let resp =
                        client::send_command("group", serde_json::json!({"action": "list"}))?;
                    println!("{}", resp["message"].as_str().unwrap_or(""));
                    Ok(())
                }
            },
            SpmCommand::Sync { paths, list, prune } => {
                println!(
                    "{}",
                    crate::sync::discover_applications(paths, *list, *prune)?
                );
                Ok(())
            }
            SpmCommand::Fsck { fix, files } => {
                let resp = client::send_command(
                    "fsck",
                    serde_json::json!({
                        "fix": fix,
                        "files": files,
                    }),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or(""));
                Ok(())
            }
            SpmCommand::Init {
                root,
                from_system,
                fix_backend,
                install_daemon,
            } => {
                if unsafe { libc::geteuid() } != 0 {
                    return Err(SpmError::permission_denied("Initialization requires root"));
                }
                crate::bootstrap::init_system(root.as_deref(), *from_system, *fix_backend)?;
                if *install_daemon {
                    crate::bootstrap::install_daemon_service()?;
                }
                Ok(())
            }
            SpmCommand::Verify { package, all, file } => {
                if let Some(path) = file {
                    let p = std::path::Path::new(path);
                    let unresolved = crate::package::verify::verify_elf_file(p)?;
                    if unresolved.is_empty() {
                        crate::output::step_success(format!(
                            "'{}': all ELF dependencies satisfied",
                            path
                        ));
                    } else {
                        for msg in &unresolved {
                            crate::output::step_warn(msg.to_string());
                        }
                    }
                } else if *all {
                    let results = crate::package::verify::verify_all_packages()?;
                    if results.is_empty() {
                        crate::output::step_success("All packages have satisfied ELF dependencies");
                    } else {
                        for (pkg, unresolved) in &results {
                            crate::output::section(pkg.to_string());
                            for msg in unresolved {
                                crate::output::step_warn(msg.to_string());
                            }
                        }
                    }
                } else if let Some(pkg) = package {
                    let unresolved = crate::package::verify::verify_elf_deps(pkg)?;
                    if unresolved.is_empty() {
                        crate::output::step_success(format!(
                            "'{}': all ELF dependencies satisfied",
                            pkg
                        ));
                    } else {
                        crate::output::section(format!("Unresolved libraries for '{}'", pkg));
                        for msg in &unresolved {
                            crate::output::step_warn(msg.to_string());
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
                let resp = client::send_command(
                    "self-update",
                    serde_json::json!({
                        "check": check,
                        "version": version,
                    }),
                )?;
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
        let url = format!(
            "https://copr.fedorainfracloud.org/api_3/project/search?query={encoded}&limit=20"
        );
        if let Some(val) = fetch_json(&url, 10) {
            if let Some(items) = val.get("items").and_then(|e| e.as_array()) {
                for item in items {
                    let full_name = item
                        .get("full_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?");
                    let description = item
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    results.push(SearchResult {
                        name: full_name
                            .rsplit('/')
                            .next()
                            .unwrap_or(full_name)
                            .to_string(),
                        label: "[copr]".into(),
                        description: truncate(description, 70),
                        kind: SearchKind::Copr {
                            full_name: full_name.to_string(),
                        },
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
        let desc = if r.description.is_empty() {
            String::new()
        } else {
            format!("  {}", crate::output::dim(&r.description))
        };
        println!(
            "  {i:>width$}. {} {}  {}",
            crate::output::bold(&r.name),
            crate::output::dim(&r.label),
            desc
        );
    }

    let copr_count = results
        .iter()
        .filter(|r| matches!(r.kind, SearchKind::Copr { .. }))
        .count();
    let deb_count = results.len() - copr_count;
    crate::output::step_info(format!(
        "Found {} result(s) — {} Debian, {} COPR",
        results.len(),
        deb_count,
        copr_count
    ));

    // ── Non-interactive mode: just show results ──
    if yes || !std::io::stdin().is_terminal() {
        return Ok(());
    }

    // ── Interactive selection ──
    let selection = loop {
        let input = {
            eprint!(
                "  {} Enter number for source-selection guidance (or q to quit): ",
                crate::output::cyan("?")
            );
            let _ = std::io::stdout().flush();
            let mut buf = String::new();
            if std::io::stdin().read_line(&mut buf).is_err() {
                return Ok(());
            }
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
    crate::output::step_info(format!(
        "Selected: {} {}",
        crate::output::bold(&chosen.name),
        crate::output::dim(&chosen.label)
    ));
    if !chosen.description.is_empty() {
        crate::output::step_info(format!("Description: {}", chosen.description));
    }

    // Public search results are discovery hints, never authentication roots.
    match &chosen.kind {
        SearchKind::Deb => Err(SpmError::config(format!("Public search results are discovery hints. Select an authenticated configured channel explicitly: sudo spm install {} --repo NAME", chosen.name))),
        SearchKind::Copr { full_name } => Err(SpmError::config(format!(
            "COPR project '{full_name}' is discovery-only until its release, repository URL and signing-key fingerprint are explicitly configured. Refresh that repository, then install through the authenticated candidate pipeline."
        ))),
    }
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
    s.contains('/')
        || s.contains('\\')
        || s.ends_with(".deb")
        || s.ends_with(".rpm")
        || s.ends_with(".sam")
}

fn removal_with_review(package: &str, purge: bool, yes: bool) -> SpmResult<()> {
    use std::io::{IsTerminal, Write};
    let response = client::send_command("removal-preview", serde_json::json!({"package":package,"purge":purge}))?;
    let plan = response.get("data").ok_or_else(|| SpmError::other("Missing removal preview"))?;
    let clean = crate::output::safe_output_text;
    eprintln!("{} {} ({}) [{}]", if purge { "Purge" } else { "Remove" }, clean(package), clean(plan["version"].as_str().unwrap_or("unknown")), clean(plan["scope"].as_str().unwrap_or("unknown")));
    eprintln!("Recorded paths selected for removal:");
    if let Some(paths) = plan["paths"].as_array() { for path in paths { if let Some(path)=path.as_str() { eprintln!("  - {}", clean(path)); } } }
    if let Some(cache) = plan["shared_cache"].as_str() { eprintln!("  Shared cache (last user): {}", clean(cache)); }
    eprintln!("Retained:");
    if let Some(paths) = plan["retained"].as_array() { for path in paths { if let Some(path)=path.as_str() { eprintln!("  {}", clean(path)); } } }
    eprintln!("{}", clean(plan["note"].as_str().unwrap_or("")));
    if !yes {
        if !std::io::stdin().is_terminal() { return Err(SpmError::other("Removal needs terminal confirmation; use -y to approve the displayed plan explicitly")); }
        eprint!("Continue? [y/N] "); std::io::stderr().flush()?;
        let mut answer=String::new(); std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") { println!("Cancelled; no package removed"); return Ok(()); }
    }
    let token=plan["token"].as_str().ok_or_else(|| SpmError::other("Missing removal plan identity"))?;
    let response=client::send_command(if purge { "purge" } else { "remove" }, serde_json::json!({"package":package,"yes":true,"removal_token":token}))?;
    println!("{}",response["message"].as_str().unwrap_or(""));
    Ok(())
}

fn install_environment_batch(
    names: &[String],
    yes: bool,
    limits: Option<&str>,
    repo: Option<&str>,
    no_refresh: bool,
) -> SpmResult<()> {
    use std::io::{IsTerminal, Write};
    let limits = limits
        .map(crate::package::environment::parse_resource_limits)
        .transpose()?;
    let response = client::send_command(
        "environment-prepare",
        serde_json::json!({"packages": names, "repo": repo, "no_refresh": no_refresh}),
    )?;
    let plan: crate::package::environment::install::InstallationPlan = serde_json::from_value(
        response
            .get("data")
            .cloned()
            .ok_or_else(|| SpmError::other("Missing environment plan"))?,
    )?;
    if plan.applications.is_empty() {
        for error in &plan.preparation_errors {
            eprintln!(
                "{} {}",
                crate::output::red("Not prepared:"),
                crate::output::safe_output_text(error)
            );
        }
        return Err(SpmError::other("No application was ready for activation. Review the specific preparation error; --system does not bypass unsupported scripts."));
    }
    println!(
        "\nInstallation plan · {} applications",
        plan.applications.len()
    );
    if let Some(limits) = &limits {
        println!(
            "Explicit per-application resource limits: {} MiB, CPU {}/{} period, {} tasks",
            limits.memory_bytes / 1048576,
            limits.cpu_quota,
            limits.cpu_period,
            limits.tasks
        );
    }
    println!(
        "{:<24} {:<16} {:<14} CONFIDENCE",
        "APPLICATION", "RUNTIME", "PERMISSIONS"
    );
    for app in &plan.applications {
        let runtime = format!("{:<16?}", app.recommendation.mode);
        let runtime = if app.recommendation.mode == crate::package::environment::RuntimeMode::Direct
        {
            crate::output::green(runtime)
        } else {
            crate::output::cyan(runtime)
        };
        println!(
            "{:<24} {} {:<14?} {}",
            app.descriptor.application,
            runtime,
            app.recommendation.permissions,
            app.recommendation.confidence
        );
        if let Some(root) = app.descriptor.objects.first() {
            println!(
                "  Build: {} {} [{} / {}]",
                root.name, root.version, root.repository, root.architecture
            );
        }
        for object in app.descriptor.objects.iter().skip(1) {
            println!("  Additional payload: {} {} [{} / {}]", object.name, object.version, object.repository, object.architecture);
        }
        for evidence in &app.dependency_evidence {
            use crate::package::capability::Satisfaction;
            match &evidence.satisfaction {
                Satisfaction::Package { repository, package, package_version, architecture, provided_relation, provided_version, archive_bytes } =>
                    println!("  Requirement: {} needs {} -> {} {} [{} / {}], capability range {:?} {}, archive {} bytes", evidence.consumer, evidence.requirement, package, package_version, repository, architecture, provided_relation, provided_version.as_deref().unwrap_or("unversioned"), archive_bytes),
                Satisfaction::HostAbi { path, .. } => println!("  Host ABI: {} needs {} -> {} (ELF architecture/version definitions verified; not package configuration)", evidence.consumer, evidence.requirement, path.display()),
                Satisfaction::Engine { feature_version } => println!("  Archive feature: {} needs {} -> independent SPM support {}", evidence.consumer, evidence.requirement, feature_version),
            }
        }
        let commands = crate::package::environment::entrypoints::discover(&app.descriptor)?;
        for command in commands { println!("  Published command: {} -> managed {}", command.name, command.executable.display()); }
        for record in &app.descriptor.runtime.initialization {
            println!("  Native initialization: {} {} ({}): {}", record.package, record.phase, record.script_digest, record.result);
            println!("{}", crate::output::safe_output_text(&serde_json::to_string_pretty(&record.actions)?));
        }
        for reason in &app.recommendation.reasons {
            println!("  Reason: {reason}");
        }
        for warning in &app.recommendation.warnings {
            println!("  {} {warning}", crate::output::yellow("Notice:"));
        }
    }
    println!(
        "Archive bytes for new objects: {}\nNew immutable payload bytes: {}\nReused objects: {}",
        plan.download_bytes, plan.new_object_bytes, plan.reused_objects
    );
    println!("Preparation downloads authenticated archives for inspection; no application is activated yet.");
    for error in &plan.preparation_errors {
        println!("{} {error}", crate::output::red("Not prepared:"));
    }
    let mut excluded = Vec::new();
    let mut restricted = Vec::new();
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(SpmError::other("Interactive approval requires a terminal; use -y to accept ordinary recommendations"));
        }
        loop {
            print!("Proceed? [Y/n/details/exclude NAME/restrict NAME] ");
            std::io::stdout().flush()?;
            let mut input = String::new();
            if std::io::stdin().read_line(&mut input)? == 0 {
                return Err(SpmError::other("Installation cancelled"));
            }
            let input = input.trim();
            match input {
                "" | "y" | "Y" => break,
                "n" | "N" => return Ok(()),
                "details" => println!("{}", serde_json::to_string_pretty(&plan)?),
                _ => {
                    let (action, name) = input.split_once(' ').unwrap_or((input, ""));
                    if !plan
                        .applications
                        .iter()
                        .any(|a| a.descriptor.application == name)
                    {
                        println!("Unknown application");
                        continue;
                    }
                    match action {
                        "exclude" => {
                            excluded.push(name.to_owned());
                            println!("Plan updated: {name} excluded");
                        }
                        "restrict" => {
                            restricted.push(name.to_owned());
                            println!("Plan updated: {name} restricted: no network or home access, writes only in private /tmp. Desktop compatibility is limited.");
                        }
                        _ => println!("Select one of the displayed actions"),
                    }
                }
            }
        }
    }
    let response = client::send_command(
        "environment-activate",
        serde_json::json!({"token": plan.token, "excluded": excluded, "restricted": restricted, "limits": limits}),
    )?;
    println!("{}", response["message"].as_str().unwrap_or(""));
    if response["data"]["success"].as_bool() == Some(false) {
        return Err(SpmError::other(
            "Some applications were not activated; inspect the per-application outcomes above",
        ));
    }
    println!("System commands are published in /usr/local/bin. Ensure that directory is on the PATH of the shell that will run them.");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn install_no_refresh_and_purge_approval_are_explicit_cli_options() {
        let parsed=SpmArgs::try_parse_from(["spm","install","--no-refresh","fastfetch"]).unwrap();
        assert!(matches!(parsed.command, SpmCommand::Install { no_refresh:true, .. }));
        let parsed=SpmArgs::try_parse_from(["spm","purge","fixture"]).unwrap();
        assert!(matches!(parsed.command, SpmCommand::Purge { yes:false, .. }));
        let parsed=SpmArgs::try_parse_from(["spm","purge","-y","fixture"]).unwrap();
        assert!(matches!(parsed.command, SpmCommand::Purge { yes:true, .. }));
    }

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
    #[test]
    fn repository_recovery_commands_are_available() {
        for argv in [
            vec!["spm", "repo", "doctor", "--offline"],
            vec!["spm", "repo", "doctor", "--fix", "--offline"],
            vec!["spm", "repo", "enable", "debian"],
            vec!["spm", "repo", "disable", "debian"],
        ] {
            assert!(
                SpmArgs::try_parse_from(&argv).is_ok(),
                "missing command: {argv:?}"
            );
        }
    }

    #[test]
    fn update_supports_explicit_watch_cancel_and_force() {
        for flag in ["--watch", "--cancel", "--force", "--status"] {
            assert!(
                SpmArgs::try_parse_from(["spm", "update", flag]).is_ok(),
                "missing {flag}"
            );
        }
        assert!(SpmArgs::try_parse_from(["spm", "update", "--force", "--watch"]).is_err());
    }

    #[test]
    fn help_describes_native_setup_and_current_environment_options() {
        use clap::CommandFactory;
        let mut command = SpmArgs::command();
        let install = command
            .find_subcommand_mut("install")
            .unwrap()
            .render_long_help()
            .to_string();
        for option in [
            "--auto-environment",
            "--resource-limits",
            "--system",
            "--repo",
        ] {
            assert!(install.contains(option));
        }
        assert!(install.contains("not a guarantee of stability"));
        let init = command
            .find_subcommand_mut("init")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(!init.contains("dnf"));
        assert!(!init.contains("apt"));
        assert!(!init.contains("Reinstall bundled"));
        let repo = command
            .find_subcommand_mut("repo")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(repo.contains("repo doctor"));
    }

    #[test]
    fn repository_channels_replace_all_family_and_version_switches() {
        for flag in ["--stable-debian", "--newest-redhat", "--prefer-newest"] {
            assert!(SpmArgs::try_parse_from(["spm", "install", "example", flag]).is_err());
            assert!(SpmArgs::try_parse_from(["spm", "upgrade", "example", flag]).is_err());
        }
        assert!(
            SpmArgs::try_parse_from(["spm", "install", "example", "--repo", "channel"]).is_ok()
        );
        assert!(SpmArgs::try_parse_from(["spm", "upgrade", "--repo", "channel"]).is_err());
        assert!(SpmArgs::try_parse_from(["spm", "sync", "--files"]).is_err());
        assert!(SpmArgs::try_parse_from(["spm", "sync", "--list"]).is_ok());
        assert!(SpmArgs::try_parse_from(["spm", "repo", "priority", "channel", "10"]).is_ok());
    }

    #[test]
    fn script_and_authentication_exceptions_have_independent_explicit_interfaces() {
        assert!(
            SpmArgs::try_parse_from(["spm", "install", "./app.deb", "--allow-unsigned-local"])
                .is_ok()
        );
        for args in [
            vec!["spm", "install", "./app.deb", "--allow-host-script"],
            vec![
                "spm",
                "install",
                "./app.deb",
                "--system",
                "--allow-host-script",
            ],
            vec!["spm", "install", "./app.deb", "--acknowledge-system-risk"],
        ] {
            assert!(SpmArgs::try_parse_from(args).is_err());
        }
        assert!(SpmArgs::try_parse_from([
            "spm",
            "install",
            "./app.deb",
            "--system",
            "--allow-host-script",
            "--acknowledge-system-risk",
            "--allow-unsigned-local"
        ])
        .is_ok());
        let args = SpmArgs::try_parse_from([
            "spm",
            "install",
            "repository-app",
            "--allow-unsigned-local",
            "-y",
        ])
        .unwrap();
        assert!(args
            .execute()
            .unwrap_err()
            .to_string()
            .contains("requires one local"));
        let id = "a".repeat(64);
        for action in ["inspect", "cancel", "renew", "inspect-host"] {
            assert!(SpmArgs::try_parse_from(["spm", "scripts", action, id.as_str()]).is_ok());
        }
        assert!(SpmArgs::try_parse_from(["spm", "scripts", "authorize", id.as_str()]).is_err());
        assert!(SpmArgs::try_parse_from([
            "spm",
            "scripts",
            "authorize",
            id.as_str(),
            "--allow-unsupported-script"
        ])
        .is_ok());
    }
}
