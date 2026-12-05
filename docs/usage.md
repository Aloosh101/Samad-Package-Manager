> Current hardening behavior and operational limits: [hardening-status.md](hardening-status.md).

# Usage

Current local version: **0.4.0**. See [current runtime/integration behavior and
limits](local-release-0.4.0.md); historical verification headings retain their
original version numbers.

SPM 0.4.0 source authentication, scoped key import, mirror configuration and
compatibility limits: [independent-engine.md](independent-engine.md).
Local archive exceptions and private script execution: [script-compatibility.md](script-compatibility.md).
Use `--color auto|always|never` before the command; automatic colors respect
`NO_COLOR`, `TERM=dumb` and output redirection.

**Note**: Package operations and repository queries require `spmd`. Local bootstrap, completions and root recovery/Guardian commands have direct local paths.

## Getting Started

```bash
# Start the daemon (must be root)
sudo spmd &

# Or install as a systemd service
sudo spm init --install-daemon
sudo systemctl start spmd

# Verify daemon is running
spm ps
```

## Reviewed removal and cached-metadata installation

```bash
sudo spm install --no-refresh fastfetch git curl
sudo spm remove fastfetch
sudo spm purge fastfetch
sudo spm remove -y fastfetch
```

Multiple names share the application environment plan (up to 64). Repository
package names and supported runtime requirements still determine eligibility.
`--no-refresh` uses retained authenticated metadata and forbids metadata/mirror
rediscovery downloads for that operation. It still permits authenticated archive
downloads, does not waive signatures/expiration, and does not cancel a previously
started refresh or permanently disable the daemon's independent update schedule.
Missing/expired cache requires an explicit `sudo spm update`. Concurrent refresh
fails with a retry message rather than being silently waited for or restarted.

`remove` and `purge` first display package/scope, recorded paths and retained data,
then require `y`/`yes` (the default is No). Non-interactive use requires explicit
`-y`; it does not infer consent from EOF. Even `-y` displays the plan. System
removal checks the reviewed plan identity again under the database write lock.
A changed package or owned integration record requires a new preview. Modified or
shared files are preserved; environment generations and user data remain retained.
No dependency cascade is implicitly added to these single-package commands.

## Package Operations

```bash
# Install from repositories
spm install nginx
spm install figlet cowsay --yes           # Non-interactive

# Install from a local file (.deb / .rpm / .sam)
spm install ./package.deb
spm install ./package.rpm --replace       # Force reinstall

# Install with sandbox isolation
spm install --sandbox nginx               # Standard sandbox
spm install --sandbox strict nginx        # Strict isolation
spm install --smart nginx                 # process-local loader isolation for cross-distro

# Repository/channel selection (names must already be configured)
sudo spm install kate --repo debian
sudo spm install blender --repo fedora
sudo spm repo priority debian 10          # Preference for new, unpinned selections

# Package conversion (install without extracting)
spm install ./package.deb --convert-only ./package.deb # Convert the specified archive without installing

# Remove packages
spm remove nginx
spm remove nginx --yes                    # Non-interactive

# Purge (remove + config files)
spm purge nginx

# Autoremove orphaned dependencies
spm autoremove --yes

# Upgrade packages
spm upgrade                               # Upgrade all packages
spm upgrade nginx                         # Upgrade specific package

# Distribution upgrade
spm dist-upgrade --yes

# Cleanup orphaned files and cache
spm cleanup
spm cleanup --force                       # Skip confirmation
```

## Repository Management

```bash
# Add a repository
spm repo add debian --source deb \
  --mirror https://deb.debian.org/debian

spm repo add fedora --source rpm \
  --mirror https://mirror.example.com/fedora

# List repositories
spm repo list                            # Includes disabled repositories
spm repo doctor                          # Verify signed mirror metadata and cache
spm repo doctor --offline                # Configuration/cache only, no network
sudo spm repo doctor --fix --offline     # Recover legacy temporary filenames
sudo spm repo enable debian              # Enable explicitly
sudo spm repo disable debian             # Retain configuration, exclude from resolution

# Remove a repository
spm repo remove debian

# Create a local repository
spm repo create myrepo --source native --path /var/spm/myrepo

# Publish a package to a repository
spm repo publish myrepo ./package.sam

# Generate signing keys for a repository
spm repo gen-key myrepo

# Sign a repository
spm repo sign myrepo
```

## Search & Query

```bash
# Search local repository index
spm search hello
spm search "build essential"
spm search nginx

# Search remote repositories (Debian / COPR)
spm gs ffmpeg                             # Global search
spm gs ffmpeg --yes                       # Install directly from results

# Find which package owns a file
spm search-file /usr/bin/curl

# View package details
spm info bash
spm info nginx

# List files owned by a package
spm files curl

# Show package dependencies
spm depends bash

# Show reverse dependencies
spm rdepends bash
```

## Transaction History

```bash
# View transaction log
spm history

# View specific transaction
spm history --id 5

# Undo a transaction
spm history --id 5 --undo
```

## Configuration

```bash
# Show current configuration
spm config show

# Set a configuration value
spm config set log_level debug

# Rebuild SONAME index (after adding repos)
spm index rebuild
```

## System Management

```bash
# Initialize SPM directories and database
spm init
spm init --from-system                    # Discover external system applications
spm init --install-daemon                 # Install spmd systemd service

# Database integrity check
spm fsck
spm fsck --fix                            # Repair issues
spm fsck --files                          # Check file records

# Discover external applications into a separate observation inventory
spm sync
spm sync --list                           # List saved filesystem observations
spm sync --prune                          # Remove missing observations only

# Process check (deleted shared libraries)
spm ps
```

## Sandbox Management

```bash
# List installed sandboxes
spm sandbox list

# Run a command in a sandbox
spm sandbox run nginx -- /bin/bash
```

## System Analysis

```bash
# Full system analysis
spm analyze

# Specific analysis modes
spm analyze --mode orphan                 # Find orphaned packages
spm analyze --mode conflicts              # Find file conflicts

# Trace a binary's library dependencies
spm analyze --trace /usr/bin/ffmpeg

# Hardware detection
spm detect                                # Detect GPUs and suggest drivers
spm detect --install                      # Auto-install suggested drivers
```

## Package Building

```bash
# Build a .sam package from a directory
spm build ./my-package
spm build ./my-package --output ./dist
spm build ./my-package --sign my-key      # Sign with Ed25519 key
```

## Snapshots (Btrfs)

```bash
# Create a snapshot
spm snapshot create

# Rollback to a snapshot
spm snapshot rollback --id 20240101_120000
```

## Group Management

```bash
# Create spm UNIX group
spm group create

# Add user to spm group
spm group add alice

# Remove user from spm group
spm group remove alice

# List group members
spm group list
```

## Self-Update

```bash
# Update the matching five-binary bundle from the default stable release channel
spm self-update

# Check for updates without installing
spm self-update --check

# Update to a specific version
spm self-update --version 0.4.0

# After update, restart the daemon
sudo systemctl restart spmd
```

The default query uses GitHub's stable `latest` channel; prereleases require an
explicit versioned selection. Prefer the [reviewed beta installer](installation.md)
for SELinux/AppArmor-aware installation/startup verification. The daemon's
self-update transaction is not the same as that installer's policy checks.

## Shell Completions

```bash
spm completions bash > /etc/bash_completion.d/spm
spm completions zsh > /usr/share/zsh/site-functions/_spm
spm completions fish > ~/.config/fish/completions/spm.fish
```

## Guardian attachment

Start and freeze the external transaction in a dedicated administrator-controlled
cgroup before any package mutation, then attach as root:

```sh
sudo spm guard-attach --pid PID --cgroup /sys/fs/cgroup/TRANSACTION \
  --plan handoff.json --before-mutation
```

Review the whole ownership plan once. `--yes` does not bypass identity or frozen
boundary checks. SPM never starts the manager. Unknown external outcomes require
manual reconciliation through `guard-status` and `guard-repair`; backups remain.
See hardening-status.md for the exact operational limits.

Search displays actual repository, version and architecture. It builds a lightweight
authenticated catalog once per metadata generation without library indexing.

## Native maintainer actions (0.4.2)

Supported maintainer scripts execute native service, account and directory actions;
unknown syntax/operations reject before deployment. Exact forms and limitations
are listed in [independent-engine.md](independent-engine.md).

Inspect durable effects after interruption or a reported action failure:

```sh
sudo spm native-actions
sudo spm native-actions --retry RECORD_ID
```

Retry explicitly repeats the remaining recorded script actions. It does not
repair or acknowledge an interrupted package/filesystem transaction. For manifest
hooks or effects already reconciled manually, preserve the audit record with:

```sh
sudo spm native-actions --acknowledge RECORD_ID --note 'Describe verified reconciliation here'
```

Guardian can observe a retained externally started systemd **service** invocation
using `--unit NAME.service` alongside its PID, cgroup, plan and --before-mutation.
The caller must arrange the frozen boundary before any mutations and prevent
restart/collection until observation finishes. SPM never launches the service.
A verified matching successful result permits automatic scoped ownership release;
failed/unknown outcomes retain repair evidence. PID-only observation cannot prove
success and still requires reconciliation. Scope units do not provide executable
exit status and cannot enable automatic completion.

## Application environment recommendations

Ordinary system repository installs can prepare shared application environments with an English batch approval screen. `sudo spm install app-one app-two` analyzes each application independently; `details`, `exclude NAME` and `restrict NAME` control the proposal. Use `--system` explicitly for the existing host-integrated transaction path when a package needs system services or host setup. See [application-environments.md](application-environments.md) for scope, limitations, desktop integration, resource limits and repair commands. Steam support is experimental, not certified.

## Repository channels and priorities

```sh
spm repo list
sudo spm repo priority debian 10
sudo spm repo priority fedora 50
sudo spm install kate --repo debian
sudo spm install blender --repo fedora
sudo spm upgrade blender                  # Same saved repository
sudo spm upgrade blender --repo debian    # Explicit channel change, reviewed plan
```

Repository names must exist, be enabled, authenticated and provide the requested
application. For a new unpinned application, the lowest numerical priority wins;
equal priorities use repository name order. SPM then chooses the newest eligible
build *inside that repository*. It does not compare unrelated distribution build
versions to choose a channel. Dependencies prefer the application's repository,
then configured channel priority, with the existing compatibility checks.

An application's selected source is saved. Ordinary reinstall and upgrade stay
within it even if priorities change; a disabled/missing source fails visibly.
Changing source requires an explicit `--repo`. The plan displays previous and
proposed versions/repositories and warns about a downgrade. Activation rechecks
the current installation so replaying an old ordinary plan cannot change a
channel or downgrade. Exact pending-token repair and explicit rollback retain
their recovery intent. An automatic replan
cannot silently downgrade or change archive family. Existing legacy/host installs
require migration; `--repo` currently uses the reviewed application-environment
path and rejects combinations with host/local/legacy modes.

A repository/channel chooses releases; its mirrors are equivalent download
endpoints, selected for trust and availability. A name such as `stable` does not
certify stability. Fedora release repositories are not rolling releases. A real
rolling channel must be configured as such by its publisher; SPM does not convert
release repositories into rolling ones. Different applications may follow
different configured channels. Side-by-side versions under one application name
are not implemented.

Previous family/newest CLI switches have been removed, not aliased. Global
source/newest configuration keys are no longer supported. Public global-search
results are discovery hints; choose an authenticated configured repository before
installing.

## Help and diagnosis

```sh
spm --help
spm install --help
spm sandbox --help
spm repo doctor --help
spm repo doctor
sudo spm repo doctor --fix
spm -V                         # Also: spm --version
```

Repository diagnosis is `spm repo doctor`, not a top-level `spm doctor` command.
Use `spm fsck` for database checks. Lowercase `-v` is not a version option.

## External application discovery

```sh
spm sync                         # Accessible system paths plus own user paths
spm sync --path "$HOME/Applications"
spm sync --list                   # List observations without rescanning
spm sync --prune                  # Remove missing observation records only
sudo spm sync                    # Separate system inventory; no other users' homes
sudo spm sync --list
```

Discovery reads desktop entries and executable headers in known application/bin
paths. Additional `--path` directories must be absolute. It does not execute
applications, read system package databases, install/uninstall payloads, infer
file ownership or satisfy package dependencies. Plain executables are labelled
candidates, not verified installed applications. Versions remain Unknown unless
explicit application metadata supplies a claim, which remains unverified. The
Desktop Entry specification's `Version` is never treated as an app version.
Ambiguous wrappers remain unresolved; distinct launch arguments retain distinct
identities. Duplicate observed executable targets/launchers are merged.

Observations use a separate `applications.sqlite` inventory, outside package
ownership tables: `/var/lib/spm/applications.sqlite` for root, or
`~/.local/state/spm/applications.sqlite` for the caller. User/root inventories are
separate. Managed SPM launchers/store objects are excluded. Directory symlinks are
not traversed. Canonical file targets and resolved launch executables are fenced
to approved system roots, the caller's own application roots or explicitly added
paths; a default system scan does not read home files through links. Desktop entries are limited to 64 KiB with bounded fields. Scans are bounded to depth five, 30,000 entries and 10,000 records;
errors/limits are reported and disable pruning. Inaccessible evidence is not
proof of removal. `--prune` only deletes observation rows when all saved evidence
and the executable are missing. It never deletes application files. Previous
package-database imports are neither updated nor automatically deleted.

The former `sync --files` operation and daemon import endpoint are removed.
Repository refresh (`spm update`) and diagnosis (`spm repo doctor`) are separate.

### Unsigned local archives

`spm install ./application.deb --allow-unsigned-local` displays the canonical
archive path and complete SHA-256, then requires typing `INSTALL` in a terminal.
The consent applies to those exact bytes only; `-y` cannot supply it. It does not
authorize raw host maintainer scripts, SUID permissions or AppArmor changes.
Unsupported initialization still stops before activation, even after archive
consent has been given.

### Non-expiring Debian repository metadata

SPM rejects a signed repository Date older than the previously authenticated cache
generation during refresh. A non-expiring Release must contain Date. For repositories
that should publish fresh snapshots, an administrator can add
`release_max_age_days = 30` to the repository configuration; values must be 1..36500.
Omitting this bound permits dated immutable distribution base snapshots. First
contact, or explicitly reinitializing the repository cache, has no learned newer
snapshot; use an age bound when that bootstrap risk is unacceptable.
