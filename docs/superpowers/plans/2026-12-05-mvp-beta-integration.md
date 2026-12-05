# MVP Beta Integration Implementation Plan

> **For agentic workers:** Use executing-plans to implement task-by-task in this checkout. Do not delegate implementation by default. The user requires implementation code first, then tests; this overrides tests-first skill defaults. Track progress with checkboxes and preserve an evidence ledger.

**Goal:** Make default user/system application installation produce usable,
owned, recoverable command/menu entry points, then clarify recommendations and
improve authenticated planning reuse and bounded native script translation.

**Architecture:** A shared pipeline accepts a peer-authenticated installation
scope. One activation manifest owns descriptors, command launchers and desktop
entries across install/update/remove/repair/rollback; existing immutable objects
and worker boundaries are retained. Host integration remains a separate choice.

**Tech Stack:** Existing Rust/clap, SQLite, Unix peer credentials, immutable store,
Linux workers, existing conch-parser AST and NativeAction IR, systemd zbus API.

**Spec:** ../specs/2026-12-05-mvp-beta-integration.md

## Global constraints

- Documentation/planning only in the originating turn; none of these fixes exists
  merely because its checkbox or proposed interface appears here.
- Preserve the large dirty codex/independent-engine checkout, including untracked
  implementation. Never reset/clean or start from HEAD and lose this work.
- No native package-engine fallback: apt-get/dnf/rpm/dpkg must not become SPM's
  dependency resolver, installer, verifier or fake-success compatibility stubs.
- Team identity only: astech team; contact astech.iq@gmail.com. No personal names,
  private credentials, or invented project domain/contact information.
- Product output English. No AI model in the privileged installation path.
- Preserve unsigned-local and host-script exceptions as separate, typed, exact-byte
  decisions. No -y consent, implicit escalation, broader replay or daemon-wide bypass.
- Complete implementation first, then add/run meaningful tests. Do not claim a
  RED/GREEN sequence that did not happen. Keep tests focused on changed contracts.
- No commits, pushes, releases, destructive history operations or primary-host app
  installs. The user tests applications personally. Never test raw host scripts on
  the primary machine. New SPM deployment needs successful checks and current scope.
- Existing 0.4.5 deployment is historical evidence, not proof of this new plan.

## Review focus

- Successful install but no executable on an ordinary shell's PATH.
- User/system plan or launcher confusion, including sudo HOME and forged owner IDs.
- External command collisions, user replacement of owned files, and symlink races.
- Interrupted publication after one of descriptor/SQL/CLI/menu steps; recovery and
  rollback must restore a coherent generation without deleting unrelated files.
- Stale authenticated indexes, misleading confidence and native translation that
  silently changes shell semantics or exposes a host service to private scripts.

## File map and proposed interfaces

Reuse src/package/environment/{install,references,launch,resolve,recommend}.rs,
src/cli/{args,client}.rs, src/daemon/mod.rs, src/db/users.rs,
src/package/install/{user,remove,upgrade}.rs, src/sandbox/desktop.rs,
src/index/mod.rs, src/package/query/catalog.rs and compatibility/{parser,executor}.rs.
Create focused modules scope.rs, entrypoints.rs and activation.rs beneath
src/package/environment instead of further growing the CLI/daemon dispatchers.

Proposed internal contracts (names may change together, semantics may not):

- InstallScope::{System, User { uid: u32 }}; separate from HostInstall intent.
- ScopedApplication { scope: InstallScope, application: String } identifies every
  plan, active generation, command ownership record and recovery operation.
- scope::descriptor_path(&ScopedApplication) -> SpmResult<PathBuf> and
  scope::library_view(&ScopedApplication, &EnvironmentDescriptor) -> SpmResult<PathBuf>.
- EntrypointSpec { name: String, executable: PathBuf } binds a command to the root
  application's packaged executable; serialize arguments as data, not shell text.
- EntrypointRecord records scope/application, published path, payload identity and
  generation, sufficient to check ownership before replace/remove.
- ActivationRecord records reviewed token, owner/scope, target/previous generation,
  entrypoint operations and durable progress; it is root-controlled authority.
- Activation should use explicit scope arguments throughout; legacy global lookup
  wrappers are migration helpers, not a second policy path.

Paths: keep existing system descriptors at environments/APP for compatibility;
reserve environments/.users/UID/APP for broker-managed user generations. Keep
shared objects content-addressed. Version scope/ownership metadata compatibly:
old global records map only to System, never to the current caller by inference.
Implementers must inspect current schema and validate migration before changing it.

## Task 1: Authenticated scope through preparation and activation (P0)

**Files:** new scope.rs; environment/mod.rs, install.rs, references.rs, cli/args.rs,
daemon/mod.rs, db/users.rs and descriptor/plan serialization tests.
**Consumes:** peer UID, existing generation format and approved plan token.
**Produces:** ScopedApplication used by all later tasks.

- [ ] Implement default user versus sudo system availability through the same
  reviewed pipeline. --system remains root-only explicit host/FHS intent.
- [ ] Add --scope user|system to scoped application install/list/remove/upgrade and
  sandbox run/repair/rollback commands. An unprivileged caller cannot select system
  mutation; return a clear sudo instruction. Root --scope user without a non-root
  target is rejected in this milestone; do not infer a target from client HOME or
  SUDO_UID. On unqualified runtime lookup, prefer the caller's user installation,
  then system; generated launchers always provide their explicit saved scope.
- [ ] Bind prepared plans and replay protection to scope, owner and exact inputs;
  enforce on the daemon, not just in CLI option validation.
- [ ] Resolve homes via authenticated identity. User home publication runs after
  dropping to that user; never follow writable home paths as root.
- [ ] Carry scoped lookup into launch/list/upgrade/remove/repair/rollback; retain
  existing global descriptors and reject ambiguous legacy migration explicitly.
- [ ] Provide explicit application/scope selection for an ambiguous launcher;
  a system launcher always selects system scope, not a same-named user package.
- [ ] Queue acceptance cases scope_no_sudo, forged_scope_rejected,
  cross_user_plan_rejected and legacy_system_descriptor_preserved for Task 7.

## Task 2: Publish owned CLI entry points (P0)

**Files:** new entrypoints.rs, environment/launch.rs, runtime worker entry point,
cli/args.rs, sandbox/mod.rs, integration filesystem helpers.
**Consumes:** scoped application, exact root payload and reviewed descriptor.
**Produces:** entry-point specs/records for activation, cleanup and collision checks.

- [ ] Discover root-package executable entry points in supported bin paths, validate
  executable mode and target containment; do not export dependency package tools.
- [ ] Generate argv-preserving launchers through SPM's environment launcher. Use a
  trusted installed worker for global launchers; no raw payload symlink bypass.
- [ ] Publish system commands under /usr/local/bin and user commands under resolved
  ~/.local/bin with safe ancestry/identity and correct scope binding.
- [ ] Refuse unrelated existing files/symlinks and unsafe names; report the owner,
  command and explicit scoped alternative. Record user-versus-system shadowing.
- [ ] Detect missing PATH directories. Offer a dedicated idempotent integration
  command; support documented shell startup files only, with an explicit request.
  Do not promise to alter the invoking parent shell from a child process.
- [ ] Queue root-only command export, multi-command packages, argv with spaces and
  metacharacters, direct/compatibility/restricted routing, collisions, symlink races
  and PATH-ready/not-ready fixtures for Task 7.

## Task 3: One recoverable activation transaction (P0)

**Files:** new activation.rs, environment/install.rs and references.rs,
sandbox/desktop.rs, package journal integration and SQL install records.
**Consumes:** Task 1 identity and Task 2 owned entry-point operations.
**Produces:** durable activation/recovery state and meaningful user outcomes.

- [ ] Preflight all required CLI/menu conflicts before visible activation.
- [ ] Journal intent and previous ownership before filesystem/SQL changes. Define
  publication order and compensation explicitly; do not pretend SQL and filesystem
  changes are one inherently atomic transaction.
- [ ] Emit Installed only after descriptor, SQL and all required entry points are
  coherent. Incomplete records block unsafe launch and give the exact repair action.
- [ ] Repair is idempotent; unchanged external files are preserved. Menu generation
  reuses the same saved policy as CLI entry points. No artificial GUI shortcut is
  required for a package without desktop files.
- [ ] Queue injected failures after each publication step, repeat repair, interrupted
  activation and menu/CLI policy parity for Task 7.

## Task 4: Scope-preserving update/remove/rollback (P0)

**Files:** activation.rs, entrypoints.rs, environment/install.rs,
package/install/{remove,upgrade,user}.rs, references.rs and scoped SQL records.
**Consumes:** durable ownership and generation records from Tasks 1–3.

- [ ] Upgrades add/remove renamed commands and switch the owned generation with
  recovery; retain channel pins, explicit channel changes and stricter permissions.
- [ ] Remove only matching owned entry points; do not unlink a user-modified file
  or another application's command. Preserve user data and references for other users.
- [ ] Rollback restores the matching entry points and desktop entries, not only the
  descriptor. GC remains conservative across both scopes, plans and script pins.
- [ ] Queue upgrade-renamed-command, remove-user-replacement, same-name-two-scopes,
  shared-object-retention and rollback-entrypoints scenarios for Task 7.

## Task 5: Honest recommendations and efficient authenticated planning (P1)

**Files:** environment/{recommend,resolve,install}.rs, cli/args.rs,
index/mod.rs and query/catalog.rs; new index cache module if needed.

- [ ] Separate generic runtime caveats, concrete unresolved requirements and
  advisory evidence. Generic warnings alone must not force every build to low.
- [ ] Explain selected/saved channel, priority and considered build identity;
  preserve distinct repository/version/architecture search results.
- [ ] Distinguish archive reuse, catalog loading, dependency-index building and
  download progress in output; show unavailable security evidence honestly.
- [ ] Cache derived dependency metadata against authenticated source generations,
  configuration and trust inputs. Revalidate expiry/revocation and prevent refresh
  generation mixing; unsigned derived JSON must never become the trust root.
- [ ] Queue generic_warning_not_unresolved, unknown_not_safe, channel_selection_reason,
  index_reused_for_unchanged_inputs and changed_or_expired_trust_invalidates cases.

## Task 6: Bounded native translation and inspectable action reports (P1)

**Files:** compatibility/{parser,executor,requests}.rs,
cli/scripts.rs, integration/system.rs and installation plan output.
**Consumes:** current NativeAction IR and private/host execution boundaries.

- [ ] Extend the existing compiler rather than introducing an AI or second shell
  implementation. Expose native actions, targets, phases and durable results.
- [ ] Start with explicit stdout/stderr suppression to /dev/null and descriptor
  duplication only where AST semantics are preserved. Reject substitutions,
  arbitrary output paths or unsupported failure/control-flow behavior explicitly.
- [ ] Translate additional common helper patterns only when a real native operation
  exists. Do not invent successful icon/font/cache helper stubs to pass installation.
- [ ] Explain native, unknown, private-runtime-required and host-integration-required
  outcomes separately. Never call an unrecognised script malicious by default.
- [ ] Show exact known native effects and bounded private output differences where
  already available. Label unanalysed/observed effects; do not promise exhaustive
  tracing of arbitrary scripts or complete rollback of raw host execution.
- [ ] Keep host D-Bus off private script roots. Supported host actions stay within
  reviewed host intent; no new per-action prompts for normal approved native work.
- [ ] Queue semantic equivalence fixtures for supported redirects, rejection of
  unknown writes/control flow, service-unit ownership, private/host separation and
  unchanged exact-consent/replay rules. Generic RPM/upgrade adapters remain deferred.

## Task 7: Verification after implementation (P0/P1 gate)

**Files:** tests/mvp_activation.rs (new), tests/independence/lifecycle.rs,
environment and compatibility unit tests, tests/general_script_compatibility.rs.

- [ ] Add the queued focused fixtures after implementation, per user instruction.
- [ ] Build a signed synthetic CLI-only package and a desktop-entry package inside
  disposable state. Test actual CLI routing and daemon peer identity, not just
  manually constructing the final descriptor.
- [ ] Verify install -> fresh shell resolves command -> argv/runtime policy ->
  upgrade -> rollback -> remove in user and system scopes; use two unprivileged
  identities for isolation/cross-user assertions. No primary-host app installs.
- [ ] Include a PATH-not-ready case and a pre-existing external command. Assert
  that partial activation is never reported as Installed.
- [ ] Run focused new tests first. Planned integration target:
  `cargo test --offline --locked -j1 --test mvp_activation -- --nocapture`.
  Privileged cases must be explicitly ignored by default and run via a disposable
  root launcher, following the existing private-worker fixture pattern.
- [ ] Run the existing signed engine-free fixture after relevant transaction/index
  changes: `cargo test --offline --locked -j1 --test independence -- --ignored --nocapture`.
- [ ] Re-run private script isolation only if worker/consent/identity boundaries
  changed. Use the optimized release worker: a previous debug artifact's 237 MiB
  identity hashing distorted readiness timing; the release fixture passed in 12.96s.
- [ ] Once behavior is green, run one integration-wide gate, not repeated blind full
  suites: `cargo test --offline --locked -j1`, strict all-target Clippy, diff checks
  and release build. Repeat only after relevant code changes or new failures.
- [ ] Record exact passed/ignored/failed cases and limitations; no percentages of
  completion or compatibility unsupported by measurements.

## Task 8: Documentation, beta gate and optional SPM-only rollout (P0)

**Files:** README, docs/{usage,application-environments,script-compatibility,
hardening-status,installation}.md, docs/man/spm.8, release/install plumbing and ledger.

- [ ] Update command help/docs together: scope versus --system versus runtime
  isolation, launcher paths, conflict handling, repair and source-selection reasons.
- [ ] Cover an ordinary user CLI example and GUI example, including the actual
  entry-point command. Avoid certifying Steam/Blender from synthetic fixtures.
- [ ] Close P0 only after the complete user/system lifecycle and failure-recovery
  acceptance cases pass. P1 limitations must be visible and cannot be called done.
- [ ] If SPM-only local deployment remains authorized, use the existing five-binary
  atomic deployment/backup pattern after checking current live activity. Bump the
  development version deliberately; do not create a public tag or release.
- [ ] Verify installed hashes/ownership, matching daemon inode/protocols and service
  configuration. Do not install an application on the user's behalf.
- [ ] Report delivered behavior, test evidence and remaining adapter limits plainly.

## Starting evidence and handoff

Read docs/development-handoff-2026-12-05.md before executing. Original script work
was deployed as 0.4.5, five matching binaries, with backup
/var/backups/spm/local-20261205T083414Z. That successful rollout and 12.96s private
worker fixture do not implement or certify the new CLI publication/user-scope work.
All tasks above are pending until checked against new implementation and evidence.
