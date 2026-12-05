# General script compatibility implementation plan

> **For agentic workers:** Use executing-plans to implement this plan inline.
> The user explicitly requires all implementation code before adding/running tests.

**Goal:** Execute distribution lifecycle scripts through a private compatibility
root and support narrowly bound, explicit unsupported-script exceptions.

**Architecture:** Preserve the native recipe compiler. Introduce a separate
durable script request service, Debian lifecycle adapter, isolated worker and
CLI inspection/authorization flow. Host-root exceptions are a different scope
with distinct consent and no guaranteed rollback.

**Tech stack:** Rust, serde, existing archive authentication, Linux namespaces,
copy-on-write staging, existing SQLite serialization and root-owned workers.

**Spec:** `docs/superpowers/specs/2026-12-04-general-script-compatibility-design.md`

## Global constraints

- No apt-get/dnf/rpm/dpkg execution or disguised success-returning substitutes.
- Never run scripts during initial preparation or modify immutable objects.
- Exact package/script/phase/plan/scope binding; one attempt per explicit grant.
- No automatic escalation or host fallback. `-y` does not grant an exception.
- English product output; astech team attribution and astech.iq@gmail.com contact.
- Preserve the existing dirty checkout; no commits, pushes or public releases.
- Write implementation first, then test code and verification, per user request.
- No host-script execution or Blender installation on the user's primary system
  during development verification.

## Review focus

- Replaced request bytes, package upgrades or changed dependency graphs cannot
  reuse a consumed or mismatched grant.
- Namespace failure, missing interpreter and missing distro helpers cannot
  silently fall back to the host.
- Forked/detached script descendants cannot survive timeout/cancellation.
- Generated symlinks, device nodes or privilege bits cannot escape staging.
- Failed/restarted host execution is explicit incomplete recovery, never
  reported as a successful rollback or retried automatically.

## Implementation phase — complete before writing tests

### 1. Durable request and authorization service

Files: create `src/package/compatibility/requests.rs`, export from
`src/package/compatibility.rs`; extend `src/package/environment/install.rs`.

- [ ] Define `ScriptScope::{Isolated, Host}`, `ScriptIdentity`, `ScriptRequest`,
  and `ScriptAttempt`. Identity includes plan token, exact archive identity,
  package/version/repository/architecture/format, phase, interpreter/arguments,
  script SHA-256, dependency graph digest and adapter version.
- [ ] Define `create_request`, `inspect_request`, `authorize_request` and
  `consume_grant`; persist root-owned records atomically under the SPM state
  directory while holding the database write lock. Reject unsafe paths and
  changed bytes. Bind host authorization to explicit system installation intent.
- [ ] Persist grant consumption before launching a worker. An attempt becomes
  completed, failed or incomplete and never becomes reusable after restart.

### 2. Debian adapter and private staging

Files: create `src/package/compatibility/debian.rs` and `staging.rs`; extend
`src/package/fetch/mod.rs` and `src/package/scripts.rs`.

- [ ] Preserve authenticated payload/script identities, interpreter and required
  lifecycle metadata. Keep acquisition separate from execution.
- [ ] Define `DebianLifecycle::invocation` for install/configure/remove/upgrade
  with correct previous-version arguments. Do not reinterpret RPM arguments.
- [ ] Define `StagingRoot::assemble` from exact ordered package objects. Use
  private writable payload copies or verified copy-on-write clones; retain
  conflict provenance, private state and real helper dependencies.
- [ ] Detect unsupported helper/bootstrap/service requirements and report them;
  never skip required dependencies or fake helper success.
- [ ] Define `StagingRoot::validate_and_seal` to reject escaping paths, special
  files, set-ID bits and unsafe permissions, then seal outputs and recompute
  provider/ABI closure before activation.

### 3. Dedicated compatibility worker

Files: create `src/bin/spm-script-worker.rs` and
`src/package/compatibility/worker.rs`; register the binary in `Cargo.toml`.

- [ ] Dedicated single-threaded worker receives a bounded, verified request via
  an inherited descriptor. Pin executable ownership/protocol and close unrelated
  descriptors before interpreter execution.
- [ ] Create user/mount/PID/IPC/UTS/network namespaces, map namespace identity,
  fork for PID 1, pivot to private staging and detach the old root. Provide only
  private proc/tmp/state and minimal devices; no host service or daemon sockets.
- [ ] Apply capability/no-new-privileges/environment/resource policies and use
  verified staging interpreters. Fail if any required isolation step fails.
- [ ] Supervisor owns a process-tree lifetime boundary, bounded logs and staging
  storage budget; timeout, cancellation and supervisor loss terminate the whole
  namespace. Do not rely only on process groups for hostile detached children.

### 4. Plan, CLI and daemon integration

Files: modify `src/package/environment/install.rs`, `src/cli/args.rs`,
`src/daemon/mod.rs`; create `src/cli/scripts.rs` if needed to keep it focused.

- [ ] Plans distinguish ready and awaiting-script-authorization applications;
  retain exact requests without running code during preparation.
- [ ] Add `spm scripts inspect REQUEST_ID` and
  `spm scripts authorize REQUEST_ID --allow-unsupported-script` for isolated
  attempts; display full identity and require typed request ID in a terminal.
- [ ] Add mutually exclusive host scope
  `--allow-host-script --acknowledge-system-risk`; require root and typed
  `RUN ON HOST REQUEST_ID`. Carry typed confirmation through validated daemon
  RPC without mistaking a client-side prompt for a security boundary.
- [ ] Host runner records non-reversible execution intent and uses the exact
  interpreter/script/arguments. Persist failure/incomplete evidence; do not
  claim containment, undo or compatibility. Never reuse isolated consent.
- [ ] Connect authorized isolated completion to validation/sealing, re-planning
  and reviewed activation. Failed scripts cannot activate applications.
- [ ] Remove generic --system advice for parser errors and empty normal plan
  tables; report structured failures, real preparation download costs and scope.

### 5. Documentation and installation plumbing

Files: modify `docs/usage.md`, `docs/application-environments.md`, README,
`install.sh` and the local deployment helper.

- [ ] Document supported Debian adapter operations and remaining unsupported
  formats/helpers. Describe exact exception commands, grant lifetime, scripts
  on upgrade/removal, failure recovery and host risk plainly.
- [ ] Install/version-check the new worker alongside the other binaries and
  include it in atomic deployment, backups and rollback.
- [ ] Bump to 0.4.5 only when the implemented scope and verification justify it.

## Test and verification phase — after implementation

- [ ] Add request tests for tampering, version/graph/scope/phase mismatches,
  consumed grants, concurrent consume, unprivileged RPC and restart recovery.
- [ ] Add real Debian script fixtures (including debconf sourced helpers),
  lifecycle argument tests and missing interpreter/helper errors.
- [ ] Add disposable-root worker integration tests: host sentinel read/write
  denied, no host socket/network access, symlink escapes rejected, generated
  set-ID/device files rejected, bounded output/storage, detached descendants
  killed, unavailable namespaces fail closed.
- [ ] Add CLI tests proving -y cannot authorize, wrong/nonterminal confirmation
  fails, isolated consent cannot authorize host execution, and errors display
  package/script/phase/scope without generic --system advice.
- [ ] Verify host behavior only in a disposable VM/root fixture, including
  interruption and incomplete recovery; never execute it on the primary host.
- [ ] Run `cargo test --offline --locked -j 1`, the explicitly selected isolated
  integration fixtures, strict all-target Clippy and release build. Record exact
  command results and skipped fixtures without inferring untested support.
- [ ] Attempt non-activating Blender compatibility in a disposable root. Report
  remaining blockers honestly; an accepted shell instruction alone is not proof
  that debconf or Blender works.
- [ ] Review changed code against the spec and failure cases, then install SPM
  locally only after checks pass and verify all installed binary hashes/service.

## Current state

Initial 0.4.5 implementation exists. The checklists above preserve the original
planned interfaces; delivery uses requests.rs for the fresh-DEB invocation
adapter, a private bounded tmpfs copy, and host.rs for the separate local-install
exception. Unsupported upgrade/removal/RPM general adapters, cyclic lifecycle
configuration and host Pre-Depends are explicitly refused. No universal
compatibility claim is made.

Verification before the last review fixes: 682 library tests passed, strict
Clippy passed, and the signed engine-free DEB/RPM/SAM lifecycle fixture passed.
Focused tests and the privileged disposable worker fixture are being rerun after
review fixes; local deployment is pending their success. Exact results and
rulings: .superpowers/sdd/2026-12-05-script-compatibility/progress.md.
