# SPM hardening implementation ledger

Approved scope: package downloads, authorization/isolation, ownership/conflicts,
resolution, ELF and archive parsing, transactions/scripts/removal, trust,
diagnostics, cooperative guardian handoff, integration tests and documentation.
LAN distribution remains deferred. Work was performed locally; no host package
installation/removal, release publication or push was performed.

## Completed implementation

- [x] HTTP partial/resume state, strict ranges/validators/status, bounded retry and atomic promotion.
- [x] Central peer-credential authorization; propagation of diagnostic failures; unprivileged sandbox worker.
- [x] Foreign-file protection, complete batch overlap checks and explicit replacement policy.
- [x] Exact repository/provider/version requirements; fail-closed resolution; alternatives, source selection and native version bounds; shared local/upgrade/dependency paths.
- [x] ELF SONAME/architecture/GNU version checks; immutable process-local runtime wrappers and actual loader search validation.
- [x] In-process DEB/RPM structure, boundary, compression and traversal validation; unsupported archive structures reject explicitly.
- [x] Guarded scripts, SQL transactions, durable filesystem compensation, committed cleanup, safe removal and retired upgrade-link handling.
- [x] Payload/script-bound SAM signatures; authenticated live/cached repository metadata and package checksums.
- [x] Conservative orphan reasons, fsck integrity/error semantics, bounded Debian sync and offline Btrfs recovery staging.
- [x] UUID/process-identity-scoped guardian gate, single approval, owned-file capture, pidfd resume, SQL finalization and separate durable repair namespace.
- [x] CLI guard/status/explicit reconciliation, shell completions and initialization before daemon startup; sandbox worker release packaging.
- [x] Failure regression tests and independent review fixes: backup identity, orphan guardian journal association, retryable reconciliation, old upgrade files, complete ELF replacement scope and recursive metadata fsync.

## Verification

Final comprehensive test run: `cargo test --locked --all-targets -- --test-threads=1`:
547 library tests plus 2 binary tests passed, 0 failures (549 total).
Strict all-target Clippy (`-D warnings`) and the locked build of all three binaries passed after final integration.
`bash -n install.sh` and `git diff --check` pass.

Tests use temporary files, in-memory databases, local HTTP fixtures and harmless
owned subprocesses. Hook tests select operations without invoking host mutation
commands. Arbitrary package script side effects and external manager transactions
are deliberately not claimed to be universally reversible.

## Operational boundaries

[Hardening status](../../hardening-status.md) is the current behavior specification.
Privileged namespace/cgroup deployment, real native-manager handoff, offline
Btrfs activation and multi-distribution installation remain release validation
activities; they were not exercised against the host. Unsupported features fail
explicitly (including RPM database sync, archive hardlinks, legacy overriding
DT_RPATH and unavailable kernel isolation). Guardian requires a cooperative
pre-mutation launch plan and does not claim interception of every external writer.
