# Hardening implementation and operational boundaries

The approved hardening work is implemented locally. SPM remains experimental:
unit and temporary-fixture tests do not certify privileged installation on every
distribution. The 0.4.0 verification installed the binaries and repository configuration
locally; its package lifecycle tests ran in a temporary isolated root.
See [independent-engine.md](independent-engine.md) for current trust policies and limits.

## Downloads and trust

Incomplete HTTP transfers stay in URL/validator-bound `.part` files. Resume uses
the actual on-disk length, checked ranges and bounded retries; complete responses
are promoted atomically. Transport completion does not replace publisher checks.

SAM signatures bind the canonical manifest and the entire compressed payload,
including scripts. Trusted invalid signatures always fail. Local DEB archives normally
require a trusted detached OpenPGP `.asc` signature; local RPMs also support
verified embedded signatures and payload digests. `--allow-unsigned-local`
permits one exact unsigned DEB/RPM after typed hash-bound confirmation; existing
invalid signatures still fail. Daemon-wide `SPM_UNSAFE` does not waive DEB/RPM
local authentication. Script permissions are a separate decision. See
[script compatibility and exceptions](script-compatibility.md).
Debian InRelease/Release hashes authenticate index and package bytes. RPM uses
explicit detached repomd signatures or HTTPS metalink digests, followed by primary
checksums and embedded archive signatures; these policies are distinguished in
reports. Native indexes use detached Ed25519 signatures. Cached roots
and retained index bytes are reauthenticated, including Debian Contents. Legacy
plaintext-only cache generations must be refreshed with `spm update`.

## Resolution, parsers and runtime

Requirements belong to an exact repository/provider/version. Resolution fails
closed, includes capability providers' dependencies, models Debian alternatives,
pins fetched identities, and preserves dependency order/cycle diagnostics through
cache hits. Metadata changes invalidate cache entries. Repository, local archive,
upgrade and discovered ELF providers use resolved transactions. Version bounds
use Debian or RPM ordering within the chosen source; source selection is explicit,
not a claim that versions from different distributions are interchangeable.

DEB validates archive structure, required members and compression/tar completion.
RPM validates header bounds/alignment and parses ASCII newc records, modes,
symlinks and checksums. Traversal, unsupported hardlinks and malformed/truncated
inputs fail explicitly. Each expanded payload stream is bounded to 512 MiB; decoded control/scripts are
bounded to 16 MiB where applicable. These limits do not bound total process memory.

ELF checks inspect actual SONAME, architecture and GNU version requirements.
Immutable content-store objects are not patched after hashing. Executables use
content-hashed external wrappers with a process-local library search path. The
loader-visible provider is checked in search order. Host core libraries must pass
compatibility checks; SPM does not replace them. Legacy DT_RPATH that overrides
the private environment is rejected. This is not universal ABI compatibility.

## Ownership and transactions

Foreign files and foreign system package records are protected, including with
`--replace`. Complete batches are checked for overlaps before deployment. Only
verified owned links are retired; changed/untracked files are preserved. Upgrade
and removal use guarded filesystem changes and SQL transactions. Manual/automatic
install reasons prevent manual packages from being classified as removable leaves.
Absent-repository packages are retained during distribution upgrades.

Durable filesystem journals capture originals before publication. SQL commit
markers determine crash recovery. Committed cleanup cannot trigger rollback;
changed backups or external replacements require repair. Shared-parent recovery
can defer until sibling journals finish. Store publication is staged, synced and
content-verified; directory identities include path framing, type and mode.

Package script compatibility is checked before mutation. Supported account,
directory and service recipes now execute natively; unknown syntax and unsupported
triggers fail closed. Package scripts are not executed through a shell. Native
effects retain durable intent/completion records and explicit retry/acknowledgement.

## Sandbox and diagnostics

User sandbox execution runs locally as the user, through the installed root-owned
`spm-sandbox-worker`. Standard uses user/mount/UTS/network namespaces and process
hardening. Strict adds a real PID namespace supervisor, private proc/tmp, seccomp
and Landlock. Full also requires a delegated cgroup v2 hierarchy and enrollment
before user code. Unsupported kernels, missing helper/delegation or isolation
failures return errors. Privileged namespace/cgroup behavior was not tested on the
host; install the helper alongside the CLI before use.

Daemon authorization uses kernel peer credentials and centrally rejects
unprivileged root-effecting requests. `fsck` verifies ownership/content and reports
unresolved problems as failure. `sync` discovers filesystem application observations in a separate inventory;
it does not read system package databases or adopt their ownership. Partial
scans disable observation pruning. Btrfs rollback stages `spm-recovery-root` under `/.spm-recovery`;
activation requires an offline recovery environment. It never replaces running `/`.
`spm init` works before a daemon exists; shell completions have a CLI command.

## Cooperative guardian

`sudo spm guard-attach --pid PID --cgroup PATH --plan handoff.json --before-mutation`
attaches to a transaction started externally and already frozen before mutation.
The plan is a JSON object with `packages` and `files` arrays. The dedicated cgroup
must be administrator controlled, frozen and contain a stable participant set.
One approval binds the UUID, process identities, cgroup and complete ownership plan.
SPM captures only unchanged verified owned artifacts and resumes the existing
transaction. Cancellation before cleanup leaves it frozen. Legacy spawn-style
`guard` commands return an error; SPM never launches or restarts the manager.

External exit status cannot be established from pidfd readiness alone. Optional
`--unit NAME.service` instead binds a root-owned systemd invocation before resume
and verifies its terminal result. Successful verified handoffs finalize exact
approved SPM ownership automatically and preserve captured originals. Unknown or
failed outcomes retain the repair gate. Empty cgroup alone is never success.
This is an explicit cooperative boundary, not transparent interception of all root
writes. No live native-manager transaction was used in verification.

Inspect `spm guard-status [UUID]`. After manual filesystem/database reconciliation,
use `spm guard-repair UUID --note 'specific reconciliation evidence' --acknowledge-reconciled`.
Ordinary filesystem journals use `--normal-journal`; orphan guardian filesystem
journals use `--guardian-journal`. These explicit acknowledgements archive records
and retain backups; they do not perform the reconciliation or erase external data.

LAN discovery/distribution remains deferred as agreed. Live privileged package
manager, reboot/Btrfs activation and multi-distribution deployment trials remain
release validation work, not guarantees supplied by the local test suite.

## Verification record

The complete serial all-target suite passed 549 tests (547 library, two binary)
with zero failures. The source requires Rust 1.92; verification used Rust 1.96.1.
Strict all-target Clippy (`-D warnings`) and a locked build of all three binaries
passed after integration. The initial suite did not exercise privileged live installation. A later
root-isolated live test is recorded below; native-manager mutation, reboot and
host cgroup setup have not been tested. Reconcile old pending journals before
upgrading across filesystem identity format changes; mismatched evidence is
preserved for operator repair.


## Local execution verification — 3 December 2026

The release binaries were installed locally and `spmd.service` restarted
successfully. Installed binary SHA256 hashes matched the locally built release
artifacts; the normal user CLI received `spmd is running` from the active service.
An older user-path daemon executable was backed up and replaced with a link to
the installed daemon to avoid running a different version accidentally.

A separate disposable root ran an actual root-owned daemon and completed:

- Signed SAM build, creating a previously absent output directory.
- Installation and execution of a harmless shell test package.
- `fsck --files` after installation.
- `--replace` reinstallation without hanging.
- Removal, verification that its FHS link was absent, and another file check.
- SQLite integrity check (`ok`) with zero remaining test-package rows.

Live testing exposed and fixed root-prefix handling in fsck/removal and a
reentrant database mutex acquisition during store ownership checks. Deployment
now passes its existing connection through the store API. The disposable daemon
was stopped after verification; the installed system service remains running.
The serial suite still passes 549 tests and strict all-target Clippy passes.
This does not validate a real RPM/DEB primary-manager handoff or arbitrary packages.

### Host service deployment check — 3 December 2026

The packaged service and bootstrap now share `data/spmd.service`. The privileged
package manager requires host filesystem writes; `ProtectSystem=false` avoids
read-only deployment failures. A write probe inside the running service mount
namespace succeeded. A trusted, signed `astech-local-test` SAM was installed via
the system daemon, executed, and removed successfully (not just under SPM_ROOT).
The test temporarily hid repository configuration while its authenticated cache
was unavailable, and restored Debian configuration afterward.

Debian bookworm archive/release and trixie archive public keys were downloaded
from ftp-master.debian.org and their fingerprints checked against its published
key list. Other configured repositories were retained as `.list.disabled` until
their trust configuration is prepared. The authenticated Debian refresh was
started; completion is not yet asserted.

The host database still contains a legacy nano installation. A full host fsck
reported 106 existing ownership/hash issues; these were not automatically
reconciled. This does not constitute a clean host integrity check.

Validation: locked release binaries built successfully; 547 library tests passed.
A repository-wide formatting check reports existing formatting differences; no
blanket reformat was applied.

### Repository diagnostics and recovery — v0.3.6

`spm repo doctor [--offline]` reports repository configuration, authenticated
cache availability, disabled/interrupted states, and signed mirror metadata
checks. Online checks validate metadata signatures, not every package download
or cache freshness. `sudo spm repo doctor --fix` migrates legacy `.list.refreshing`
and `.list.disabled` files to canonical TOML with an explicit `enabled` flag;
embedded explicit disables and original file permission bits are preserved.
Existing canonical files are never overwritten by migration. `repo enable` and
`repo disable` replace configuration atomically and retain unrelated settings.
Reports redact URL credentials, query parameters, and fragments.

Refresh and repair share an advisory process lock released by the kernel on
exit/crash; concurrent operations return a clear busy error. No repository files
are renamed to track new refresh operations. Empty enabled repository sets now
produce an actionable error rather than a successful 0/0 update. Debian and RPM
use authenticated mirror fallback; RPM replicas are alternatives for each logical
repository. Failed refresh attempts retain the preceding cache generation.

Validation: 559 library and two binary tests passed; strict all-target Clippy and
locked release builds passed. Independent review findings for explicit disable
recovery and private configuration permissions were reproduced with failing
tests, fixed, and re-reviewed. Root daemon E2E evidence:
`/var/lib/spm-repository-e2e-lZXTVclC/verification.txt`. The E2E checked ordinary
user diagnosis, denied unprivileged repair, legacy migration, explicit toggling,
empty-refresh failure, concurrent-operation rejection, connection failure
classification, disabled repository listing, and version 0.3.6.

The installed local CLI/daemon/helper were updated to 0.3.6. Host recovery
retained Debian enabled and migrated the other four legacy disabled configs
without enabling them. Host Debian cache authentication passed. No public GitHub
release was created by this version update.

### Live progress and update sessions — v0.3.7

Progress channels now belong to requests rather than UIDs. Task-local channels
are explicitly propagated into daemon blocking workers and restored afterward,
so simultaneous requests do not steal one another's output. Progress frames use
JSON serialization. The CLI flushes each event immediately, clears/reuses a
width-limited TTY download line, separates completion messages, and displays an
activity indicator for quiet phases. Redirected output remains plain lines.
Repository diagnosis emits results incrementally instead of returning one large
report after all checks.

Repository updates run independently of their viewers. `Ctrl+C` detaches;
`spm update --watch` reattaches to the current/most recent update, `--status`
reports its ID/owner/state, and `--cancel` requests cancellation. The originating
sudo UID is accepted only from an authenticated root request; operation control
is limited to that owner or root. `sudo spm update --force` requests cancellation
and waits for the old worker to finish before starting a replacement. It does
not bypass an active filesystem lock. A blocked network read may delay
cancellation until its configured timeout, and a force wait has a 30-second
limit with an explicit stopping-state error. Replay is bounded and download
frames coalesced. Session history is in memory and ends on daemon restart.

Fresh signed metadata still authenticates every refresh. Debian/RPM reuse
compressed index bytes only if their exact checksums match that newly verified
metadata. File labels distinguish package catalogs from file ownership catalogs
and include file counts. Phase messages cover verification, parsing, cache
publication and SONAME indexing. Disabled repositories remain disabled and are
listed with an exclusion reason and an explicit activation command. A no-op
`doctor --fix` reports that it made no repairs.

The slow signed HTTP fixture at `/var/lib/spm-037-e2e-1350pmz3/verification.json`
verified detach/reconnect without a second download, owner watch/status/cancel,
rejection of an unrelated user, force cancellation followed by a new update,
signed cache publication and diagnosis output arriving before completion. The
E2E also exposed an accepted-socket read race: a request arriving after accept
could fail with EAGAIN/Broken pipe. A failing regression reproduced it; bounded
request reading now runs on a blocking worker with socket timeouts.

Verification: 573 library plus two binary tests passed, strict all-target Clippy
passed, and locked release binaries built. Local CLI, daemon and helper were
updated to 0.3.7. The real Debian refresh authenticated/reused all eight cached
indexes and completed in about four seconds. The host update log is
`/tmp/spm-037-host-update.log`. No public GitHub release was published.

An additional real OpenPGP-signed Debian fixture exercised the installed binary
in an 80-column pseudo-terminal. Evidence:
`/var/lib/spm-037-debian-tty-k6gv9l38/verification.json`. It produced 16 live
download frames, each at most 77 display columns, with file labels/counters and
estimated time. The next refresh fetched InRelease again but made no second
Packages.gz request, proving authenticated index reuse through actual HTTP.
Final local binaries match the release build hashes; the service remains active.


## Independent engine 0.4.0 verification

The locked suite passed 592 library tests and two binary tests. The explicit
engine-free integration test passed signed DEB/RPM/SAM refresh, search, install,
execution, offline archive reuse, upgrade and removal in a temporary root with
no external package-engine or signature-verification executables. Edited RPM source attestations were rejected.
Strict all-target Clippy and the release binary build passed. The locally installed
three binaries match their release-build SHA256 values; spmd is active.

Live repository verification authenticated Debian/Ubuntu signed metadata and
Fedora/RPM Fusion metadata through their explicit HTTPS metalink policy. The
refresh published all five repository caches and completed the SONAME index in
221 seconds; offline doctor authenticated all five caches. Doctor found unreachable mirrors
alongside working alternatives; this is degraded connectivity, not a missing key.
No third-party host package installation was needed for this smoke test.

Terminal smoke tests confirmed `always` overrides NO_COLOR, while `never` and
redirected `auto` output contain no ANSI styling. A complete typed numeric
progress-event protocol, universal distribution-script compatibility and revised
legacy installer onboarding remain separate work; see the support document.

## Native boundary 0.4.1 verification

The full suite passed: 607 library tests and binary checks. Strict Clippy and all
four release binaries passed. Explicit private D-Bus and privileged disposable
cgroup fixtures passed. Signed DEB/RPM/SAM lifecycle tests passed under exec tracing,
including engine marker denial, native ELF execution, search cache reuse,
authenticated-input tamper rejection and refresh invalidation. The exec trace
contained no package-engine or GPG executable invocation. These fixture results
do not certify arbitrary distribution maintainer-script compatibility.

Local deployment: all four 0.4.1 binaries installed, spmd active, CLI/daemon hashes
matched the release build. Host search measured 5.836 seconds for the first
catalog build and 0.218/0.216 seconds for subsequent queries. This is a local
measurement, not a performance guarantee. SELinux executable labels were restored
to the host policy after installation. Previous binaries were retained in a
root-only backup. No foreign package was installed on the live host during this
verification.

## Native recipes and Guardian completion — 0.4.2

Installed locally with all four release hashes matching, and spmd active. Fresh
verification on 2026-12-04 passed 638 library tests, binary checks, strict Clippy and
the signed engine-free lifecycle fixture. Three privileged/private-bus fixtures
were also explicitly run during delivery; the real retained systemd service
completed successfully after its original cgroup was pruned. No native package
manager was used in that host test.

Known maintainer operations now execute native service/account/directory recipes;
unknown syntax and unimplemented triggers still fail before deployment. Native
effects keep durable progress, explicit retry and reconciliation records. Guardian
can finalize a verified matching successful systemd invocation automatically;
PID-only or failed/ambiguous operations retain repair evidence. Detailed supported
forms and failure semantics are in independent-engine.md.

The refreshed local search smoke took 6.717s for a cold catalog and 0.220s warm.
Unit/temporary-root evidence is not certification for arbitrary distribution
scripts or every host. conch-parser 0.1.1 emits an upstream future-Rust macro
compatibility notice, while current builds and strict project checks succeed.

## Application environment implementation (2026-12-04)

Descriptor-backed launch, retained shared objects, recoverable activation markers and explicit desktop Exec routing are implemented. Normal compatibility is not confinement; Restricted currently uses conservative strict-worker restrictions. No production vulnerability feed or Steam GUI certification is claimed. Automatic generation retirement, arbitrary foreign libc/loader pairs and general D-Bus activation rewriting remain unsupported. See [application-environments.md](application-environments.md).

## Repository channels and observation inventory — 0.4.4

Public family/version strategy switches were removed. Application plans select a
configured repository, persist its identity, and retain it across ordinary
upgrades. Explicit channel changes are reviewed, with prior/new builds and
potential downgrades visible. Missing or disabled pins do not fall back silently.
`--repo` uses application-environment planning; legacy host/local modes reject it.

External discovery is a bounded, non-executing filesystem scan. Its separate
SQLite inventory is never consumed as package ownership or dependency authority.
User and system inventories are separate. It does not prove provenance or app
completeness and deliberately leaves wrapper-based launchers unresolved.
