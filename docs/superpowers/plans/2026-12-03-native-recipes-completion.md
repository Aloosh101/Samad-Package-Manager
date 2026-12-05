# Native Recipes and Guardian Completion Implementation Plan

> **For agentic workers:** Use executing-plans with independent domains delegated as prescribed by dispatching-parallel-agents; tests first. Preserve unrelated working changes.

**Goal:** Execute supported maintainer operations natively and finalize verified Guardian handoffs automatically.
**Architecture:** Bounded shell AST to typed actions, preflight before execution, isolated native account/directory executors; read-only systemd invocation binding for external outcomes.
**Tech Stack:** Rust, shell syntax parser only (no shell runtime), libc, zbus, SQLite/FsJournal.
**Spec:** docs/superpowers/specs/2026-12-03-script-recipes-guardian-completion-design.md

## Global Constraints
- No native package engine/helper launches or embedded engine libraries.
- No arbitrary shell execution; unknown operations reject before mutation.
- Test roots only for privileged actions; no live manager handoffs.
- astech team and astech.iq@gmail.com only; no public release/push or unrelated commits.

## Review Focus
- Hidden commands in branches/substitutions must reject even if current phase would not run them.
- Unknown tail after a supported command must fail preflight with no side effects.
- Account interruption must not corrupt existing files or silently leave mixed state.
- User/sandbox installs must never execute host-global actions.
- Service restart/collected result/remaining child must never fabricate Guardian success.

## Task 1: Parse and execute typed maintainer actions
- [x] Add failing real behavior tests for literal service commands, phase guards, account/directory commands, shell injection and unknown-tail atomic rejection.
- [x] Implement bounded AST compiler under src/package/compatibility/; produce typed actions and explicit diagnostics; compile all branches before choosing phase.
- [x] Execute actions in scripts::run_script with no shell; deny host actions in user/sandbox flows and retain repair evidence on interrupted effects.
- [x] Add fixture coverage and focused tests; no script text accepted without matching execution.

## Task 2: Native account and directory actions
- [x] Add isolated failing tests for idempotence, UID/GID collisions, unsafe fields, symlinks, modes and interrupted multi-file changes.
- [x] Implement locked metadata-preserving account updates and no-follow directory operations in src/integration/accounts.rs and directories.rs.
- [x] Connect typed executor; no live account modifications in tests.

## Task 3: Verified Guardian completion
- [x] Add regression tests for exact invocation success, failure, restart, collected result and cgroup completion.
- [x] Bind optional service unit to frozen attachment; observe same invocation without launching anything.
- [x] Finalize only exact approved ownership under SQL/journal; keep unknown/error recovery conservative.

## Task 4: Integration and delivery
- [x] Run full tests, private bus/native fixtures, strict Clippy and release build.
- [x] Obtain fresh review; fix important findings with regressions.
- [x] Update support documentation/version and install four verified binaries under existing local authorization; measure smoke results.

## Delivered result

Implemented and installed locally as 0.4.2. The current support contract is in
`docs/independent-engine.md`; arbitrary shell, generic distribution helpers,
unsupported triggers and RPM numeric lifecycle conditions are not accepted.
Automatic Guardian finalization requires a verified systemd service invocation;
plain PID-only observation remains conservative. Native action interruption and
foreign-manager failures retain recovery evidence rather than pretending success.
Detailed verification and deviations are recorded in the execution ledger.
