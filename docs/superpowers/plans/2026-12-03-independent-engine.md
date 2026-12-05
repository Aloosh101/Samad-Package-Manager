# Independent SPM Engine and Clear Terminal Output Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make SPM operate without external package-manager engines or cryptographic executables, with consistent, readable terminal output.

**Architecture:** Repository adapters produce verified, immutable package candidates. One mirror service, trust layer and downloader serve all formats; the existing resolver and transaction engine consume exact candidates. Terminal rendering belongs to the client, independently of daemon execution.

**Tech Stack:** Rust; existing reqwest/rustls, quick-xml, Sequoia OpenPGP, ed25519-dalek, pubgrub, SQLite and compression libraries. Evaluate specialized parsers before adding dependencies.

**Spec:** User requirements recorded in Global Constraints below; this document is the consolidated scope and implementation sequence, not evidence that the features already work.

## Global Constraints

- No runtime requirement for apt, apt-get, dnf, yum, dpkg, rpm, rpm2cpio, gpg or gpgv in SPM's own repository, solver, verification and installation operations.
- Prefer Rust libraries. Audit transitive native dependencies and dynamic linkage; do not claim a self-contained binary until the supported build proves it. libc/kernel facilities and package payload runtime dependencies are separate from package-manager engines.
- Preserve existing working Debian behavior and signed SAM support. Reuse completed functionality rather than replace it wholesale.
- Use astech team and astech.iq@gmail.com in project ownership/contact text.
- Never silently overwrite foreign-manager files or databases. Preserve root/owner authorization and existing transaction recovery.
- No insecure fallback when signatures, checksums or repository identity fail. No automatic trust merely because a key was downloaded.
- A supported package must either install with declared compatibility or fail before modifying the host. Arbitrary distribution scripts are not guaranteed portable.
- This plan does not authorize an unrelated history rewrite, destructive host cleanup, public release or push. Preserve unrelated working-tree changes.

## Review Focus

1. Same package name with different versions, architectures or repositories must never substitute for the resolved candidate.
2. A mirror changing files during resumed download must not mix representations or bypass final verification.
3. Missing metadata signatures must be distinguished from unreachable servers; package signatures do not authenticate dependency metadata by themselves.
4. Interrupted publication or installation must preserve the last valid state and permit explicit recovery.
5. Untrusted names/messages containing terminal control sequences must not escape into terminal rendering or machine output.

## Delivery sequence

### Task 1: Inventory and exact package identity

**Files:** Cargo.toml; src/types/config.rs; src/package/resolver/mod.rs; src/package/solver.rs; src/package/transaction.rs; src/package/fetch/mod.rs. Create src/package/candidate.rs.

**Interface:** `PackageCandidate` carries repository ID, source format, exact native version, architecture, repository-relative archive path, expected size/digest and verification provenance. Resolver output and fetch input use the same candidate; no fetch-by-name re-selection.

- [x] Inventory executable invocations, native dependencies and runtime linkage; classify SPM operations separately from optional package scripts and host integration.
- [x] Add failing fixtures for duplicate names across repositories, versions and architectures, and candidate changes between planning and execution.
- [x] Introduce the candidate representation and pass it through resolution, download and transaction validation; invalidate/replan if authenticated metadata changes the chosen artifact.
- [x] Verify those fixtures and existing resolver/transaction tests; document remaining independence gaps.

### Task 2: Shared source and mirror service

**Files:** src/types/config.rs; src/config/repos.rs; src/config/repos/health.rs. Create src/config/repos/mirrors.rs and source adapter modules as needed.

**Interface:** Explicit direct-base, mirrorlist and metalink source descriptors resolve to ordered mirror candidates for each logical repository. Archive paths remain attached to their logical source, not to arbitrary mirrors.

- [x] Add failing fixtures for direct sources, mirrorlist/metalink parsing, Fedora/RPM Fusion release versus updates layouts, redirects, malformed responses and all-mirrors-failed diagnostics.
- [x] Implement bounded parsing, HTTPS policy, redirect validation, measured mirror ranking and sequential failover; redact credentials and preserve configured preferences. Distinguish endpoint HTTP errors from transport failures.
- [x] Cache discovered mirrors with bounded lifetime; retain working configured mirrors during discovery failures. Never rewrite configured release numbers silently.
- [x] Use this service for both refresh and archive retrieval. Verify local controlled mirrors first, then official live endpoints as a separate smoke check.

### Task 3: Trust and repository adapter completion

**Files:** src/package/fetch/verify.rs; src/verify.rs; src/config/repos.rs; src/package/fetch/debian.rs; src/package/fetch/rpm.rs; src/package/fetch/gs.rs. Create focused trust/adapter modules where needed.

**Interface:** Each adapter produces candidates plus an explicit authentication result. Repository keys are fingerprint-pinned and repository-scoped. Unsatisfied trust is an error, not a warning followed by installation.

- [x] Add fixtures for valid, expired, wrong-repository and rotated keys; changed signed indexes; missing signatures; stale/expired release metadata; hostile metadata paths and unsupported digest algorithms.
- [x] Preserve Debian InRelease → index digest → archive digest and SAM signed-index/archive chains; enforce applicable expiry and configurable freshness limits without overstating freshness.
- [x] Evaluate `rpm` and Debian parser crates against current fixtures, signature coverage, resource limits, licensing, MSRV and native dependencies. Adopt only after parity evidence; record the choice.
- [x] Implement RPM archive signature validation and an explicit metadata authenticity policy. Evaluate HTTPS metalink-provided repomd digests with a pinned trusted discovery endpoint; distinguish transport-authenticated metadata from OpenPGP-signed metadata. If upstream cannot meet the selected policy, report unsupported authentication rather than pretend adding a package key fixes metadata trust.
- [x] Add official key onboarding with verified fingerprints, repository scope and explicit rotation rules. Do not bootstrap trust from arbitrary mirrors.
- [x] Verify tampered packages, indexes and wrong keys fail before extraction/publication. Publish a channel support matrix based on passing tests.

### Task 4: One downloader and authenticated cache

**Files:** src/package/fetch/download.rs; src/package/fetch/mod.rs; src/package/fetch/debian.rs; src/package/fetch/rpm.rs; src/config/repos/jobs.rs.

**Interface:** The downloader consumes the exact candidate, validated mirror alternatives and cancellation context; returns a verified archive path. Adapters do not maintain separate hidden download implementations.

- [x] Add failing tests for interruption, validator changes, ignored Range, 416 responses, different mirrors, digest mismatch, cancellation, existing valid cache and concurrent requests for one archive.
- [x] Reuse existing partial-download machinery. Only resume across mirrors when representation identity is established; otherwise restart safely. Final full digest verification is mandatory.
- [ ] Unify timeouts, bounded retries, byte limits, archive cache identity, locks and progress events. Keep metadata publication atomic and retain previous valid generations on failure.
- [x] Remove live name-based fallback paths and dead cross-format fallback; never silently switch source after resolution.
- [x] Verify repeated unchanged operations avoid archive re-download, cancellation releases ownership after worker completion, and force operations never bypass active locks.

### Task 5: Safe independent install lifecycle

**Files:** src/package/deb.rs; src/package/rpm.rs; src/package/sam.rs; src/package/scripts.rs; src/package/transaction.rs; src/package/journal.rs; src/package/install/; src/isolation/guardian.rs.

**Interface:** Verified archive → bounded parsed payload → compatibility report → explicit transaction plan → durable commit/recovery. External-script requirements appear in the compatibility report before host mutation.

- [ ] Add fixtures for traversal, symlink/hardlink hazards, malformed headers, decompression bombs and unsupported compression; impose explicit per-archive resource limits.
- [x] Complete native format extraction/metadata coverage required by the support matrix; reject unsupported constructs clearly.
- [ ] Classify maintainer scripts and service/account/trigger requirements. Integrate supported behavior using SPM facilities; block known incompatible requirements before mutation. Static inspection alone must not be presented as a guarantee about arbitrary scripts.
- [ ] Verify secondary-manager ownership, approved handoff, shared-file handling, upgrade/removal and interrupted journal recovery in isolated environments.
- [x] Keep arbitrary third-party payload dependencies distinct from SPM engine independence; document system-service integration requirements explicitly.

### Task 6: Consistent terminal colors and structured progress

**Files:** src/output.rs; src/cli/client.rs; src/cli/args.rs; src/daemon/mod.rs; src/config/repos/jobs.rs.

**Interface:** Daemon events contain semantic level, phase, repository, artifact, progress and operation ID; no embedded ANSI. The CLI alone renders color and transient lines. Preserve compatibility with existing progress frames during migration.

- [x] Add tests for TTY versus redirected output, narrow terminals, NO_COLOR, TERM=dumb, explicit color settings, malicious escape sequences and stdout/stderr routing.
- [x] Add `--color auto|always|never`: explicit flag takes precedence; auto disables color for NO_COLOR, TERM=dumb and non-TTY output. Machine-readable modes always remain ANSI-free.
- [x] Apply consistent roles: cyan for phases/repositories, green for verified success, yellow for warnings/failover, red for errors, subdued text for secondary detail. Keep explicit words/symbols so color is never the only signal.
- [x] Show artifact/component/architecture, source, mirror, verification stage, bytes, speed and ETA where known; distinguish download, cache reuse, parsing and index building. Do not label connectivity as authentication or package authentication as repository authentication.
- [x] Keep live flushing, line clearing, width limits, watch/status/cancel and Ctrl+C detach behavior; test multi-client observation and clean redirected logs.

### Task 7: Prove independence and ship locally

**Files:** Create tests/independence/ fixtures and runner; update docs/hardening-status.md, docs/usage.md, README.md and Cargo.toml/Cargo.lock only after implementation verification.

- [ ] Build minimal isolated test environments without prohibited executables; trace executed programs and inspect runtime library requirements. Do not fake independence by inheriting host paths.
- [ ] Run signed local DEB/RPM/SAM repository scenarios: refresh, search, resolve, install, execute a simple supported payload, upgrade, remove and recover from interruption. Exercise mirror failures, offline cache, trust failures and terminal modes.
- [x] Use official repositories for limited live smoke tests, separate from deterministic tests; do not make unit tests depend on public-network availability.
- [x] Run `cargo test --locked`, `cargo clippy --locked --all-targets --no-deps -- -D warnings`, `cargo build --locked --release --bins` and `git diff --check`; obtain focused review of trust, candidate propagation and transaction changes.
- [ ] Update the version and support matrix from measured results. Install locally with a reversible binary/config backup, verify service and CLI versions, and repeat a local supported lifecycle test.

## Definition of done

SPM completes the supported lifecycle with no prohibited engines installed; the fetched artifact matches the resolver's exact candidate; mirror failover and resume preserve integrity; authentication policy is explicit per channel; incompatible packages fail before host mutation; interrupted operations recover; terminal output is readable and machine output is escape-free. Any unsupported channel or package behavior remains explicitly listed rather than hidden behind a blanket compatibility claim.

## Execution checkpoint (0.4.0)

See `.superpowers/sdd/2026-12-03-independent-engine/progress.md` and
`docs/independent-engine.md` for evidence and limits. Unchecked broad steps
contain remaining work; checked steps do not imply universal package compatibility.
