# Application Environments Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver shared compatibility environments, explainable installation recommendations and normal desktop launching.

**Architecture:** Keep dependency selection, permissions and resource limits independent. A persisted descriptor is the common contract between installation, CLI launch, desktop launch and dependency retention. Deliver in ordered, independently testable stages.

**Tech Stack:** Rust; existing ELF/parser, SQLite, immutable store, namespace/Landlock/seccomp/cgroup and desktop infrastructure. Reuse existing crates first; justify and verify any additional dependency against primary documentation.

**Spec:** `docs/superpowers/specs/2026-12-04-application-environments-design.md`

## Global Constraints
- English CLI output, including reasons, confidence, permissions and unresolved requirements; text remains understandable without color.
- No automatic permission expansion after launch failure.
- Normal preserves ordinary user access; it never grants root privileges.
- Do not invoke package-manager engines.
- Preserve unrelated working-tree changes; do not reset history, commit unrelated changes, publish, or install globally as part of planning.
- Advisory evidence is optional; no claim of complete vulnerability detection.

## Review Focus
- Host library updates must invalidate incompatible selections before launch (task 2).
- Desktop quoting, actions, URL/file field codes and D-Bus activation must not bypass the environment (task 6).
- Interrupted publication, concurrent launch and garbage collection must preserve live references (task 3).
- Missing session variables, supplementary groups and 32-bit graphics dependencies must produce actionable failures (tasks 2 and 4).
- Ambiguous legacy metadata and stale advisory data must not silently weaken protection or imply safety (tasks 1 and 5).

## File responsibilities
Existing integration points: `src/package/runtime.rs`, `src/package/verify.rs`, `src/package/store.rs`, `src/package/transaction.rs`, `src/db/mod.rs`, `src/package/install/sandbox.rs`, `src/package/sandbox/{mod,worker,namespaces,landlock,seccomp,cgroups}.rs`, `src/sandbox/{mod,desktop}.rs`, `src/cli/args.rs`, and existing daemon install dispatch.
New focused modules under `src/package/environment/`: `mod.rs` (types), `resolve.rs` (providers), `references.rs` (lifecycle), `policy.rs` (permissions), `recommend.rs` (planner), `advisories.rs` (optional evidence). Match existing module registration conventions at execution time.

### Task 1: Descriptor contract and legacy mapping
**Interfaces:** `EnvironmentDescriptor` stores schema version, application identity, exact package identities, RuntimeMode, PermissionProfile, optional ResourceLimits, selected providers, state paths and provenance. `load_descriptor(path: &Path) -> SpmResult<EnvironmentDescriptor>` validates schema and ownership. Use existing identity/provider types instead of duplicating them.
- [ ] Add failing unit tests for round-trip persistence, unknown schema rejection and ambiguous legacy strict/full mappings requiring migration.
- [ ] Run `cargo test --offline --locked environment::tests` and observe expected failures.
- [ ] Implement types, persistence validation and explicit migration reporting; preserve legacy execution until descriptor publication is wired.
- [ ] Re-run the targeted tests; require PASS. Review only task-scoped diff before any scoped commit.

### Task 2: Compatible provider closure
**Interfaces:** `resolve_environment(request: &EnvironmentRequest) -> SpmResult<ResolvedEnvironment>` produces a descriptor candidate plus missing/incompatible requirements and provider evidence. `EnvironmentRequest` contains exact resolved packages, target architecture and a captured host-provider inventory; `ResolvedEnvironment` is not published state.
- [ ] Add failing fixture tests for compatible host reuse, private old-library selection, symbol-version mismatch, coherent loader/libc, mixed ELF classes, plugins/dlopen requirements and host-update invalidation.
- [ ] Run `cargo test --offline --locked environment::resolve` and observe expected failures.
- [ ] Build on `runtime.rs` and ELF verification; resolve a coherent closure rather than concatenate library directories. Report unprovable dynamic requirements.
- [ ] Re-run targeted tests; ensure host libraries are unchanged and incompatible mixtures fail visibly.

### Task 3: Shared storage and recoverable publication
**Interfaces:** `publish_environment(conn: &mut Connection, resolved: &ResolvedEnvironment) -> SpmResult<EnvironmentId>` persists versioned references and transaction recovery state. Launch acquires a retained environment handle; deletion/GC respects installed and active handles.
- [ ] Add failing temporary-store/DB tests: two apps share one dependency object; remove one retains the object; active launch pins old version; crash at each publication boundary recovers; failed upgrade preserves prior descriptor.
- [ ] Run `cargo test --offline --locked environment::references` and observe expected failures.
- [ ] Wire existing store and transaction/recovery facilities; eliminate per-app dependency extraction where store references suffice. Keep mutable state separate and expose measured space estimates.
- [ ] Re-run targeted tests and verify object counts, rollback and recovery assertions.

### Task 4: Descriptor-backed launch and permissions
**Interfaces:** `launch_environment(descriptor: &EnvironmentDescriptor, argv: &[OsString]) -> SpmResult<ExitStatus>` is the shared CLI/desktop launch entry point. Map Normal/Restricted/Strict to explicit permissions; ResourceLimits are independent and optional.
- [ ] Add failing launch fixtures for normal network/session access, supplementary groups, exact child argv, private provider selection, restricted write denial, unavailable kernel features, configurable cgroups and no silent fallback.
- [ ] Run targeted environment policy/launch tests; observe expected failures before implementation.
- [ ] Adapt runtime and sandbox workers; remove hardcoded Strict only for descriptor-backed installs. Preserve legacy semantics and reject root app payloads. Review allowlisted syscalls and filesystem rules against actual test applications; do not label restrictions complete from configuration alone.
- [ ] Re-run unit tests plus disposable worker integration fixtures. Document supported architectures and remaining dynamic-runtime limits.

### Task 5: Batch recommendations and English CLI
**Interfaces:** `recommend_installation(facts: &InstallFacts, policy: &UserPolicy) -> InstallationPlan` is pure and deterministic. Facts consume task 2 results and optional advisory evidence; the plan stores per-app reasons, confidence, unresolved requirements, estimates and final user choices. Advisory matching returns Matching/NoMatch/Unknown with source and freshness.
- [ ] Add failing planner/CLI tests for the four agreed application scenarios, unknown requirements, stale advisories, vendor backports, customized recomputation, exclusion, -y behavior and explicit vulnerability exceptions.
- [ ] Run targeted planner tests and CLI integration fixtures; observe expected failures.
- [ ] Implement reviewed rule profiles, optional advisory-provider interface, English batch summary/details/customize flow and noninteractive options. Do not activate an unverified production feed. Connect the existing single/batch installation path to persisted per-app decisions.
- [ ] Re-run tests with color disabled and JSON output where supported; verify identical decisions and honest per-app failure reporting.

### Task 6: Application-menu integration
**Interfaces:** existing `create_sandbox_desktop_entries` and removal helpers become descriptor-aware and return actionable registration results. All generated Exec/actions and supported D-Bus activations route through task 4.
- [ ] Add failing desktop fixtures for spaces/quotes, absolute executable paths, %f/%F/%u/%U, localized names, icons, actions, conflicting desktop IDs, DBusActivatable, install scope, update and removal ownership.
- [ ] Run `cargo test --offline --locked sandbox::desktop` and observe expected failures.
- [ ] Replace basename-only command rewriting, preserve desktop semantics, and register repairable transaction outcomes. Implement explicit supported D-Bus routing or disable that activation path with a visible compatibility notice. Preserve user data on removal.
- [ ] Re-run fixtures; manually launch a supported GUI app from the menu and open an associated file/link through the same descriptor.

### Task 7: Acceptance, migration and documentation
- [ ] Add end-to-end fixtures for Direct, Compatibility and Restricted installation in one batch, shared storage, upgrade/rollback and legacy migration.
- [ ] Run `cargo test --offline --locked`, `cargo clippy --offline --locked --all-targets -- -D warnings`, and `git diff --check`; resolve regressions attributable to this change.
- [ ] Run real local Steam acceptance only in a prepared non-destructive test environment: GPU, audio, network, controllers when available, child runtime and supported 32-bit dependencies. Record unavailable hardware/tests as unverified; keep Steam profile experimental until proven.
- [ ] Update `docs/independent-engine.md`, `docs/hardening-status.md`, usage and README with actual supported behavior, migration commands, permissions and advisory limitations. Update the project version only when the implementation is ready under repository versioning conventions.
- [ ] Review the full scoped change against the spec; report evidence and remaining limitations. Installation into the live system and public release are separate execution steps, not implied by this planning artifact.

## Completion criteria
All seven tasks are checked only with recorded verification. The four-app demonstration is a behavior contract, not evidence that those exact real packages work. No security or Steam-support claim exceeds actual test results.

## Execution record — 2026-12-04

Implementation was written before testing at the user's explicit request. The
original test-first checklist above is retained as the proposed sequence; its
red-phase steps are not claimed as performed.

Implemented: validated descriptors; coherent host/private ELF provider selection;
shared immutable objects and retained generations; descriptor-backed CLI launch;
independent permissions/resource limits; English batch recommendations and optional
operator advisory evidence; desktop Exec/action routing; recoverable activation,
repair and rollback; environment-preserving upgrades and host-transaction guards.

Acceptance limits: Restricted and Strict currently share one conservative policy.
Retained generations and plans remain pinned rather than using automatic lifecycle
retirement. Legacy installations require explicit migration and are not converted
automatically. Arbitrary foreign loaders, mixed ELF classes, fine-grained GUI
permissions and full distribution filesystem reconstruction are unsupported.
Steam and manual desktop GUI/file-association acceptance remain unverified.
These limits are documented in `docs/application-environments.md`; the full
original acceptance scope is therefore not claimed complete.
