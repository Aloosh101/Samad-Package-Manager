# No Native Package Manager Execution Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove all SPM-launched native package engines, preserve independent package operations, and turn Guardian into an observer of externally started transactions.

**Architecture:** Exact authenticated candidates continue through the existing SPM engine. Guardian attaches to verified frozen transactions rather than spawning a manager. Whole-transaction script compatibility is checked before mutation; common system integration uses native kernel or D-Bus interfaces.

**Tech Stack:** Rust; existing Sequoia, rpm format parser, PubGrub, SQLite, libc/nix and HTTP/compression libraries; evaluate zbus for D-Bus. No libapt/libdnf/librpm fallback.

**Spec:** `docs/superpowers/specs/2026-12-03-native-engine-boundary.md` (read first).

## Execution result (2026-12-03)

Implemented locally as 0.4.1. Evidence and precise deviations are recorded in
`.superpowers/sdd/2026-12-03-no-native-manager-execution/progress.md`.
The detailed checklists below retain the original design/test inventory. Current
support is conservative: native no-op script grammar only, `guard-attach` CLI,
manual reconciliation of unknown external exit outcomes, and old wrappers migrate
on package upgrade. No public release or repository push was performed.

## Global Constraints

- Never launch native package engines or their helpers; never delegate to their libraries.
- Publisher repositories, system libraries, application runtimes and system tools are allowed.
- No silent fallback; reject unsupported packages before deployment. Apply this to upgrades, local archives and legacy removal scripts too.
- Guardian never launches/restarts native managers; consent covers one UUID/process identity/ownership plan.
- Preserve unrelated dirty files, foreign-manager state, backups, root authorization and durable recovery. Do not commit unrelated changes.
- Use astech team and astech.iq@gmail.com for new ownership/contact text.
- No promise of transparent write interception or arbitrary shell translation.
- This plan does not authorize public release, push or destructive host experiments.

## Review Focus

1. A legacy guard invocation or recovery record must not relaunch the external program (tasks 1, 3).
2. PID reuse, forked participants, cgroup changes and reboot must invalidate consent before cleanup/signals (tasks 2, 3).
3. An unknown post-install or saved removal script must fail preflight before any package in the batch changes (task 4).
4. Service failures, library isolation and interrupted helper execution must preserve actionable transaction state (tasks 5, 6).
5. Renamed/symlinked executables, shell indirection and hidden legacy routes must not defeat the supported engine-free lifecycle (tasks 4, 7).

## File responsibilities

- `src/isolation/guardian.rs`: ownership/session state and durable handoff; remove child creation and native-command execution.
- Create `src/isolation/guardian/process.rs`: attach, pidfd identities, dedicated cgroup freeze/verification and observation.
- `src/cli/guardian.rs`, `src/cli/args.rs`: attach/status/recovery interface; retire spawn-style guard.
- `src/package/scripts.rs`: extraction and classification, no unrestricted script execution on independent transactions.
- Create `src/package/compatibility.rs`: typed preflight report and reviewed script-recipe matching.
- `src/package/transaction.rs`, `src/package/install/`, `src/daemon/transaction.rs`: enforce preflight before all mutation paths and retire bypasses.
- `src/integration/system.rs`, `src/package/hooks.rs`, `src/bootstrap.rs`: D-Bus system-service operations.
- `src/kernel.rs`, `src/daemon/mod.rs`: direct machine/PCI/module inspection.
- `src/package/runtime.rs`; create `src/bin/spm-runtime-worker.rs`: shell-free application launcher.
- `tests/independence.rs`, `tests/independence/lifecycle.rs`: deterministic engine-free proof and subprocess assertions.

## Task 1: Close legacy native-launch routes

**Interfaces:** Existing SPM operations retain their current CLI and authenticated candidate pipeline. Old spawn-style `guard ... COMMAND` returns a migration error, never runs COMMAND.

- [ ] Add failing CLI tests: original and absolute apt-get/dnf/rpm/dpkg commands cannot be launched; old guard syntax returns a migration diagnostic. Marker executables must remain untouched.
- [ ] Run `cargo test --locked guardian` and CLI tests; confirm the new assertions fail against the old spawn path.
- [ ] Remove `spawn_gated`, `spawn_gated_unchecked`, `execute_handoff` launch paths and their shell gate from production. Remove dead `run_with_progress` if still unreferenced. Preserve legacy record deserialization for inspection/reconciliation.
- [ ] Add `guard attach --pid PID --cgroup PATH --plan FILE` parsing, with implementation temporarily returning explicit unsupported until task 2 is complete. Reject `--yes` as a bypass of root/process/plan checks.
- [ ] Re-run focused tests; audit every `Command::new`, exec and shell-generation site. Record runtime executable inventory in `docs/independent-engine.md`.
- [ ] Review/stage only this task's hunks; commit if the execution workflow requests commits. Never stage the whole existing dirty checkout.

## Task 2: Attach to externally started frozen transactions

**Interfaces:** In `guardian/process.rs`, define `AttachedTransaction::attach(pid: u32, cgroup: &Path) -> SpmResult<Self>`, `verify_frozen(&self) -> SpmResult<()>`, `resume(&self) -> SpmResult<()>`, and `wait(&self) -> SpmResult<ExternalOutcome>`. `ExternalOutcome` distinguishes success, failure, disappeared/unknown, and observation lost; never treats vanished PID as success.

- [ ] Add failing tests for externally launched fixtures: attach creates no child; unrelated/running PID, PID reuse, shared cgroup, untrusted writable cgroup, non-root caller, changed membership and missing cgroup-v2 freezer are rejected.
- [ ] Implement pidfd-backed process identity using existing boot ID/start ticks validation. Validate a dedicated administrator-controlled cgroup; confirm `cgroup.events` reports frozen and all members are accounted for. Recheck immediately before cleanup and resume. Unsupported hosts remain observation-only.
- [ ] Implement observation of known participants without taking ownership of an external `Child`. Obtain a trustworthy final outcome from the supported coordination protocol; if exit success cannot be established, return unknown and require reconciliation rather than guessing from pidfd exit readiness.
- [ ] Test parent/child exit, fork/membership changes, reboot identity mismatch and observation interruption. Live signal tests use disposable fixtures, never the host package manager.
- [ ] Run `cargo test --locked guardian`; review/stage focused hunks and record supported attach prerequisites.

## Task 3: One approval per attached transaction and safe recovery

**Interfaces:** Adapt `Guardian::prepare/resume/cancel/finalize` to `AttachedTransaction`, keeping explicit phase validation and existing journal/SQL commit semantics. UUID and full process/cgroup identity bind the approved file/package set.

- [ ] Add failing tests: one approval covers the complete plan, changed plan/process requires new approval, cancellation before cleanup leaves ownership/files intact, crash after cleanup never restarts a manager, failed/unknown external outcome retains backups and repair gate.
- [ ] Implement root-only attach CLI with one complete plan preview. Require explicit safe-boundary confirmation; no cleanup on passive notifications or attach to an already mutating transaction. Rejection does not kill an independently started process by default; leave frozen or resume only through explicit operator choice and valid identity.
- [ ] Hold the SPM write lock through handoff; clean only unchanged verified SPM-owned artifacts. Preserve foreign changes and record outcome/identity durably before transitions.
- [ ] Migrate old sessions to inspect/reconcile-only where a live identity cannot be proved; preserve backups and journal acknowledgement safeguards. No automatic signals during daemon recovery.
- [ ] Run guardian/journal/ownership tests, including concurrent SPM installation and two observers. Document that passive observation is not complete write mediation.
- [ ] Review/stage task hunks and ledger evidence.

## Task 4: Native script compatibility with no engine fallback

**Interfaces:** Create `CompatibilityReport { actions, unsupported }` and `preflight_scripts(package: &PackageCandidate, scripts: &Scripts) -> SpmResult<CompatibilityReport>` in `compatibility.rs`. Local/saved scripts use a verified identity descriptor when no repository candidate exists; do not fabricate provenance. Typed actions cover only implemented service/account/tmpfile/trigger/config operations.

- [ ] Add failing tests for direct engine calls, helper calls, absolute paths, aliases/symlinks, `sh -c`, computed command names, unknown scripts and legacy saved removal scripts. Unknown scripts must reject the whole batch before its first filesystem publication, SQL change or host hook.
- [ ] Implement default-deny classification: explicit declarative actions or exact reviewed recipe matching authenticated script digest/source identity. Keep token scanning for diagnostics only. Do not execute unknown scripts or translate arbitrary shell text with regexes.
- [ ] Implement recipes for initially supported actions using SPM facilities; retain phase order, dependencies, error propagation and durable state. Unimplemented dpkg/rpm-specific triggers/configuration produce an actionable unsupported report, never skipped success.
- [ ] Integrate whole-batch preflight into repository/local/user/sandbox install, upgrade, removal, rollback/recovery paths that could execute saved scripts. Remove/route legacy HookRunner and transaction bypasses. Failed preflight must not destroy the user's input or old script records.
- [ ] Run compatibility, scripts, install/removal and journal tests. Extend signed fixtures with supported and unsupported scripts; verify all-or-nothing preflight and no prohibited executable attempt.
- [ ] Document compatibility loss explicitly for formerly accepted arbitrary scripts; review/stage focused hunks.

## Task 5: Replace simple system CLI probes and service control

**Interfaces:** Add native probe functions under `kernel.rs`; expose fallible service methods in `integration/system.rs` matching enable/start/stop/disable/reload. Host integration is separate from the package engine.

- [ ] Add failing fixtures for PCI vendor/device/class/driver reads, `/proc/modules`, uname architecture mapping, missing sysfs/procfs and malformed entries. Use injectable filesystem roots; do not require actual hardware.
- [ ] Replace uname via libc/nix, lspci via sysfs and lsmod via `/proc/modules`. Prefer existing dependencies; optional pci-info/procfs only if they reduce code without introducing executable wrappers.
- [ ] Evaluate zbus MSRV/license/features; add a pinned compatible dependency. Replace systemctl invocations with D-Bus Manager methods, including bootstrap daemon-reload. Do not treat PID-1 SIGHUP as a universal substitute for the requested service operation.
- [ ] Test service interface with a controlled bus/mock: enable is distinct from start; stopped service, missing systemd, authorization failure, disconnection and async job failure return explicit results. No silent ignored hook failure.
- [ ] Run focused tests and strict Clippy. Document ldconfig/DKMS/initramfs/GRUB as still permitted optional system integrations, without adding native package-manager calls.
- [ ] Review/stage focused hunks and evidence.

## Task 6: Shell-free application wrappers

**Interfaces:** `spm-runtime-worker` consumes a root-owned immutable wrapper descriptor, validates target/store identity, sets the private library environment and `exec`s the intended payload. User applications remain executable workloads.

- [ ] Add failing tests for spaces/non-ASCII paths, exact argv preservation, exit code/signals, changed descriptor, changed target and no `/bin/sh` invocation.
- [ ] Replace generated Shell wrappers in `runtime.rs` with launcher plus authenticated/content-addressed descriptors. Preserve the existing private-library resolution checks and never mutate already hashed store objects.
- [ ] Add explicit migration for old wrappers; update installation/self-update packaging to distribute the worker and preserve permissions. Missing worker fails clearly rather than falling back to Shell.
- [ ] Test isolated installed applications and upgrades/removal with old and new descriptors; update Cargo bin/build documentation. Keep `spm-sandbox-worker` as the existing trusted isolation boundary.
- [ ] Review/stage task hunks and evidence.

## Task 7: Prove and deliver the agreed boundary

**Files:** `tests/independence/lifecycle.rs`, `docs/independent-engine.md`, `docs/hardening-status.md`, `docs/usage.md`, version/release packaging files where applicable.

- [ ] Extend the engine-free root with installed CLI/daemon/workers and signed DEB/RPM/SAM repositories. Run refresh/search/info/resolve/install/run/upgrade/remove, offline cache and cancellation/recovery. Keep deterministic network fixtures local.
- [ ] Add a separate denial run with marker engine executables and attempted legacy guard/unsupported scripts; assert no marker executed. Trace child execs in the disposable test environment and distinguish dynamic loader/interpreters/application workloads. Absence of tools alone does not prove absence of attempted calls.
- [ ] Audit direct/dynamic subprocess sites plus generated wrappers and legacy routes. Prove native engine crates/libraries are not linked. Do not claim a string grep proves shell independence.
- [ ] Run `cargo test --locked`, `cargo test --locked --test independence -- --ignored --nocapture`, `cargo clippy --locked --all-targets --no-deps -- -D warnings`, `cargo build --locked --release --bins`, and `git diff --check`; all must pass.
- [ ] Obtain focused independent review of Guardian process identity/recovery and script preflight. Resolve findings with regression tests before local deployment.
- [ ] Update measured support matrix/version; back up binaries/config/state, install locally under the existing authorization, verify service/binary hashes and run isolated installed-binary smoke checks. Do not run real host manager handoffs as a test.
- [ ] Record remaining system-tool integrations and exact unsupported behaviors. Public push/release remains a separate user instruction.

## Deferred projects, not blockers for native package-engine independence

- Native installer replacing install.sh's curl/wget/coreutils: separate bootstrap artifact, reuse HTTP/SHA256/std::fs, require verified release authentication and atomic rollback. Shell installation tooling is not a hidden package-engine fallback.
- Source-build argv recipes replacing optional `sh -c`; compiler/build systems remain allowed workloads.
- ld.so.cache writing: evaluate against real glibc formats before replacing ldconfig; read-only Rust cache libraries are insufficient.
- DKMS replacement, general initramfs generation and GRUB installation: separate designs and VM boot tests. BLS entry writing is a limited integration, not a complete GRUB replacement.
- Automatic protection against all mutations by arbitrary root processes: requires a separately specified/enforced mediation model; do not label attach/notification monitoring as that feature.

## Definition of done

No production SPM path launches a native package engine or delegates to its
library. Supported package transactions complete without those engines; unknown
script behavior fails before mutation. Guardian only attaches to externally
started, verified transactions and never restarts them. System integration
boundaries and unsupported cases are documented and backed by executable tests.
