# SPM — Samad Package Manager

**Your System. Your Packages. Your Freedom.**

<p align="center">
  <img src="https://img.shields.io/badge/version-0.4.0-blue" alt="Version">
  <img src="https://img.shields.io/badge/rustc-2021+-orange" alt="Rust Edition">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/status-beta-green" alt="Status">
</p>

> A universal Linux package manager with content-addressed storage, cross-distro support, and sandbox isolation.

> *"Good artists copy; great artists steal."* — Picasso  
> *"Don't reinvent the wheel. Make it better, faster, and more efficient."*

SPM manages applications built for distributions such as Debian, Ubuntu, Fedora and openSUSE through its native metadata, verification and archive pipeline. Compatibility depends on the selected build and its runtime requirements.

See [package scripts and explicit local exceptions](docs/script-compatibility.md)
for private lifecycle execution and the separate archive/host-script opt-ins.

SPM manages packages from `.deb`, `.rpm`, and its native `.sam` formats through a single CLI, backed by a BLAKE3 content-addressed store, PubGrub dependency resolution, Linux namespace sandboxing, and a Unix-socket daemon with `SO_PEERCRED` kernel-level authentication.

---

## Download the beta

Download the matched five-binary bundle from the public
[0.4.0 beta release](https://github.com/Aloosh101/Samad-Package-Manager/releases/tag/v0.4.0-beta.1).
Read its requirements and verify `checksums.txt` before installation. This beta
provides Linux x86_64 GNU binaries; it is not the stable `latest` release channel.


---

## Documentation

| Topic | File |
|-------|------|
| Installation & setup | [docs/installation.md](docs/installation.md) |
| Architecture overview | [docs/architecture.md](docs/architecture.md) |
| Illustrated DEB/RPM installation and library sharing | [English](docs/package-installation-flow.md) · [العربية](docs/package-installation-flow.ar.md) |
| Principles & philosophy | [docs/principles.md](docs/principles.md) |
| Usage & commands | [docs/usage.md](docs/usage.md) |
| Contributing | [docs/contributing.md](docs/contributing.md) |

---

## Features

| Capability | Status |
|---|---|
| In-process `.deb` / `.rpm` / `.sam` extraction | Validated in-process parsers; unsupported inputs fail explicitly |
| BLAKE3 content-addressed objects and sharing | Compatible immutable objects can be reused; real savings depend on retained data |
| PubGrub dependency solver with TTL cache | Exact provider metadata, version checks and shared transaction paths |
| Linux namespace sandboxing | Unprivileged worker; kernel support required |
| Seccomp BPF syscall filtering | Enforced by Strict/Full worker |
| Landlock / Cgroup v2 integration | Strict Landlock; Full requires delegated cgroup v2 |
| Ed25519 signature + SHA256 verification | Payload-bound SAM signatures and authenticated repository metadata |
| SO_PEERCRED daemon authentication | ✅ |
| Transaction-based install with rollback | Durable filesystem journals + SQL commit markers; script side effects may require repair |
| File conflict detection + resolution | Foreign ownership protected; scoped cooperative guardian handoff |
| Extraction without dpkg/rpm commands | Implemented; host integration is separate |
| Cross-distro install (`.deb` on Fedora, `.rpm` on Debian) | Experimental |
| Authenticated daemon coordination with central storage and session launchers | Implemented; personal-scope plan activation remains incomplete |
| Self-update (`spm self-update`) | ✅ |
| Offline LAN distribution | Planned; local Unix socket is not LAN transport |
| Btrfs snapshot integration | Offline recovery staging; no live root replacement |
| Shell completions (bash/zsh/fish) | `spm completions bash/zsh/fish` |
| systemd daemon service | Installer checks service startup; boot enablement is explicit |
| Sandbox list / run (`spm sandbox`) | Requires installed `spm-sandbox-worker` and supported Linux isolation |
| Hardware detection (`spm detect`) | ✅ |
| Package build (`spm build`) | SAM payload signing implemented |
| Package conversion (`spm install --convert-only`) | ✅ |
| `.sam` native format packaging | ✅ |
| Repository signing (Ed25519) | ✅ |
| Integrity check (`spm fsck`) | ✅ |
| External discovery (`spm sync`) | Bounded filesystem observations; separate inventory, no execution or package adoption |
| Process deleted-libs check (`spm ps`) | ✅ |

---

## Quick Start

The [0.4.0 beta](https://github.com/Aloosh101/Samad-Package-Manager/releases/tag/v0.4.0-beta.1) includes a matched five-binary Linux x86_64 bundle.
Read its platform requirements and installation notes, or [build from source](#build-from-source).
Package-management commands require the daemon.

```bash
# Add Debian repo
spm repo add debian --source deb \
  --mirror https://deb.debian.org/debian

# Update metadata
spm update

# Install a package
spm install figlet
```

---

## Build from Source

```bash
git clone https://github.com/Aloosh101/Samad-Package-Manager spm
cd spm
cargo build --release
sudo install -m 0755 target/release/{spm,spmd,spm-sandbox-worker,spm-runtime-worker,spm-script-worker} /usr/local/bin/
sudo spmd                           # Start the daemon for package management
```

### Requirements

- Rust 1.92+ (required by the locked dependencies)
- Linux kernel 5.10+ (for full sandbox features)
- SQLite 3.x (bundled, no system dep)
- systemd (optional, for socket activation / daemon service)

---

## Architecture: shared storage and managed application environments

```mermaid
flowchart TD
    CLI[spm CLI: arguments, review and confirmation] --> IPC[Local Unix socket with kernel peer credentials]
    IPC --> D[spmd: authorize, prepare, transact and activate]
    D --> DB[Central metadata database and recovery journals]
    D --> STORE[Central immutable package store]
    D --> ENV[Per-application descriptors and retained generations]
    ENV --> STORE
    D --> CACHE[Central repository and archive caches]
    D --> WORK[Bounded workers for private initialization]
    ENV --> RUN[User-session launcher and runtime worker]
    RUN --> STORE
    RUN --> HOST[Verified compatible host libraries]
    CLI --> LOCAL[Local help, completions and application launch]
```

`spmd` coordinates package management and owns central state; it is not just a
storage server. Applications share immutable payloads while retaining independent
provider selections and permission policies. There is no separate managed package
store or history database in every user's home. User-facing entry points and
application data are distinct from central package storage.

The main payload store is `/var/lib/spm/store`, with application descriptors under
`/var/lib/spm/environments` and metadata in `/var/lib/spm/metadata.db`. Downloads
and repository metadata live under `/var/cache/spm`. The legacy personal-install
backend additionally uses the shared `/var/spm/packages` cache. New personal-scope
plan activation remains incomplete; the graph does not claim it is available.

Package-management requests require the daemon. Local help, completions and
persisted environment launching do not all traverse the socket. Runtime workers
run in the invoking session, not as a permanent root application process.

See [architecture](docs/architecture.md) and the illustrated
[DEB/RPM installation flow](docs/package-installation-flow.md).

---

## Build & Test

```bash
cargo check                # No codegen
cargo build                # Debug build
cargo build --release
cargo test --offline --locked -j1  # Ordinary suite; privileged fixtures are separate
cargo test --lib -- --nocapture  # With stdout
cargo clippy --offline --locked -j1 --all-targets -- -D warnings
```

---

## Project Status

SPM is an **experimental beta** (v0.4.0-beta.1). Package-management operations and the
client/daemon architecture are implemented, but transactional recovery, trust
verification, dependency enforcement and sandbox integration still have known
gaps. Cross-distribution and architecture coverage is not a production-safety
guarantee. See [hardening status](docs/hardening-status.md) for implemented
protections, compatibility changes and remaining work.

### v0.4.0 beta — Capabilities and managed runtimes

Local development additions previously numbered 0.4.x were consolidated into 0.4.0 because the latest public release at the time was older than 0.4.0. All those additions are retained.

- RPM package and virtual capabilities retain version ranges, architectures and actual providers.
- Managed roots resolve absolute links across package objects and bind compatible shared libraries read-only.
- Bounded native initialization records application links, desktop/MIME integration and deferred Chromium runtime requirements.
- System publication/removal uses ownership records and filesystem journals tied to database commit decisions. Removal/purge show a plan and require confirmation; `install --no-refresh` uses authenticated cached metadata without mirror refresh.
- Personal application activation remains disabled; unsupported script/runtime adapters block explicitly. Library availability does not grant root scripts or application permissions.
- See [implementation limits](docs/capability-runtime-implementation-2026-12-05.md) and [verification results](docs/verification-2026-12-05-capability-runtime.md). Available tests passed; the full MVP acceptance plan remains open.

### Local development 0.4.5 — Explicit exceptions and private script compatibility

- Local paths are resolved before daemon dispatch; local archive verification uses a private byte snapshot.
- Missing-signature consent and uncontained host-script consent are separate, digest-bound typed decisions.
- Fresh Debian environments can retain an unsupported-script request for one bounded private attempt, with inspection, cancellation and explicit renewal.
- Five-binary bundles include the dedicated script worker; general compatibility has documented platform/helper/lifecycle limits.

### Local development 0.4.4 — Repository channels and external discovery

- Select application sources with `--repo`; default choices use configured channel priorities.
- Installed applications retain their source across upgrades; explicit channel changes show prior/new builds and downgrade warnings.
- `sync` now discovers desktop applications and executable candidates in accessible paths, without reading system package databases or adopting ownership.
- Previous family/version-selection switches and global source preferences are removed.

### Local development 0.4.3 — Application environments (experimental)

- Shared immutable dependencies, inspected host/private library selection and English batch recommendations.
- Desktop launchers, independent resource limits, recoverable activation and environment-preserving upgrades.
- Restricted and Strict currently share one conservative policy. Steam GUI support and automatic generation retirement remain unverified or unsupported; see [application environments](docs/application-environments.md).

### Local development 0.4.2 — Native maintainer actions and verified handoff

- Compile supported shell syntax into native account, directory, service and linker-cache actions; unknown operations fail whole-batch preflight.
- Bind service actions to units shipped by the same package, and prevent host actions from user/sandbox installs.
- Persist native action progress with explicit recovery through `spm native-actions`.
- Guardian can finalize a verified externally started systemd service invocation; failed or unverifiable outcomes preserve recovery evidence.

### Local development 0.4.1 — Native execution boundary and search catalog

- Guardian no longer launches native package managers; explicit frozen-cgroup attachment preserves transaction approval and reconciliation.
- Unknown maintainer scripts and unsupported RPM transaction/trigger phases fail preflight; no shell or package-engine fallback.
- Native machine/PCI inspection, D-Bus service control, and content-addressed ELF application launchers.
- Search uses authenticated package catalogs without rebuilding the SONAME index for every RPM repository; results retain source, version and architecture.
- Release bundles include both sandbox and runtime workers, with journaled four-binary self-update.

### v0.4.0 — Independent Artifact Pipeline

- Exact authenticated archive candidates flow from resolution to installation, with digest-addressed caching and verification before publication.
- Shared downloads for DEB, RPM and SAM; HTTPS mirrorlist/metalink discovery and measured mirror failover.
- Embedded RPM signature checks use Sequoia without invoking external engines. HTTPS metalink metadata authentication is an explicit policy, distinct from signed metadata.
- Repository-scoped key import: `spm repo trust-key NAME FILE --fingerprint FULL_FINGERPRINT`.
- CLI color policy: `--color auto|always|never`, with NO_COLOR and redirected output support.
- A Linux bubblewrap integration test covers signed DEB/RPM/SAM refresh, search, install, execution, upgrade and removal without external package managers or GPG executables.
- See [independence support and limits](docs/independent-engine.md); this does not guarantee arbitrary cross-distribution scripts or applications are compatible.

### v0.3.7 — Live Progress and Update Control

- Progress streams live from blocking workers through request-specific channels.
- Terminal downloads use a cleared, reusable line with a bar, file name, file count, speed and estimated time; redirected output uses ordinary lines.
- `Ctrl+C` detaches the viewer. `spm update --watch` reconnects; `--status` shows the operation state; `--cancel` requests cancellation.
- `sudo spm update --force` cancels the preceding refresh and waits for it to stop before starting another. It never removes a live lock.
- The originating sudo user or root may watch/cancel the update. Operation history is limited to the current daemon session.
- Debian/RPM indexes reuse cached compressed bytes only when newly authenticated metadata binds their exact checksums. Downloads name Packages versus Contents explicitly.

### v0.3.6 — Repository Diagnostics and Recovery

- `spm repo doctor` checks configuration, authenticated caches, and signed mirror metadata.
- `sudo spm repo doctor --fix` recovers legacy temporary filenames without enabling explicitly disabled repositories.
- `sudo spm repo enable NAME` / `disable NAME` manage an explicit `enabled` setting.
- Refresh and repair operations cannot overlap; failed downloads retain the previous cache generation.
- Debian and RPM mirrors fall back only through the same signature and checksum checks.

### v0.3.5 — Pre-install Conflict Detection
- **Physical path scan before download**: checks `/usr/bin`, `/bin`, `/usr/local/bin`, `/usr/sbin`, `/sbin`, `/opt`, `/usr/games`, `~/.local/bin`, `~/bin` for existing files matching the package name
- **Catastrophic --replace warning**: big red warning banner when forcing overwrite of files possibly owned by other package managers
- **--replace passthrough fix**: the `--replace` flag now correctly reaches the daemon for normal `spm install` commands

---

## License, Sponsorship & Commercial Support

Copyright (C) 2026 astech team.

SPM is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version
(`GPL-3.0-or-later`).

SPM is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. You should have received a copy of the GNU General Public License along
with SPM; see [LICENSE](LICENSE), or <https://www.gnu.org/licenses/>.

Personal and commercial use are permitted under the GPL. No separate commercial
license, sponsorship payment, registration, or notification to the maintainer is
required to exercise the rights granted by that license.

SPM is maintained by **astech team**, based in Iraq. This is the project's
public team name and does not represent separate legal incorporation.

Organizations that rely on SPM are encouraged to support its development through
voluntary sponsorship or separately agreed paid services. Consulting, integration,
maintenance, training, and funded development are available only subject to an
agreed written scope, fees, and availability. Sponsorship alone does not purchase
support or a service-level commitment.

- [Licensing and project policy](LICENSING.md)
- [Commercial support policy](COMMERCIAL_SUPPORT.md)
- [Sponsorship and funding policy](FUNDING.md)
- [Contribution terms](docs/contributing.md)

For sponsorship and service inquiries, contact
**[astech.iq@gmail.com](mailto:astech.iq@gmail.com)**.
Funding-platform links will be published when available.

---

<p align="center">
  Built with <a href="https://opencode.ai">opencode</a>
</p>

### Application environments

See [application environments](docs/application-environments.md) for batch recommendations, shared dependency objects, desktop launching, recovery and current compatibility limitations.
