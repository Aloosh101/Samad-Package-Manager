# Native script recipes and automatic Guardian completion

Status: approved by the instruction to add correct support; implemented with the explicit contract in docs/independent-engine.md.

## Goal and constraints

Support useful maintainer-script operations natively and finish ordinary Guardian
handoffs without an unconditional manual repair step. Preserve the existing rule
that SPM does not start or restart APT, DNF, RPM, dpkg or their helpers. Preserve
unrelated dirty changes. Do not certify arbitrary shell scripts or erase external
changes when a foreign transaction fails.

## Confirmed causes

`package/compatibility.rs` currently has only NativeAction::Noop; preflight checks
text and `scripts::run_script` checks it again without executing useful actions.
The typed report is not yet an execution plan. Merely accepting more text would
silently skip package configuration.

`guardian/process.rs::wait` only polls a pidfd and always returns Unknown. The CLI
then unconditionally calls require_repair. A pidfd does not supply the exit status
of an unrelated process. Existing finalize also checks process-group membership,
which is insufficient for attached cgroups; its production cleanup callback is
not connected to the attach CLI.

## Chosen architecture

### A. Typed native maintainer operations

Introduce a durable, versioned compatibility plan. Whole-batch preflight produces
phase-ordered typed actions bound to exact package identity and script digest.
Execution consumes that plan rather than reparsing or executing shell text.

Initial actions: reload systemd units; enable/disable/start/stop/restart specified
package-shipped units through D-Bus; create declared system accounts/groups;
create declared directories with validated ownership/mode; refresh the linker
cache through the existing explicitly permitted ldconfig host integration.
Account changes use locked, atomic, metadata-preserving local account-file edits,
not useradd/adduser executables. Never delete an account automatically at removal.
Directory mutations use the filesystem journal and safe path traversal. User-mode
and sandbox installs reject host-global actions before mutation.

Recognize exact reviewed Debian helper-generated and RPM macro-generated recipe
forms using a real bounded shell syntax tree, not substring/regex command
scanning. Only explicitly modeled branches, arguments and substitutions are
allowed; reject all unknown syntax. Ship actual upstream script fixtures with
source/version and fixture hashes. Generic arbitrary scripts remain unsupported.
No claim of universal DEB/RPM compatibility is made.

SAM declarative hooks use the same executor. Errors propagate into a durable
pending-action record; do not downgrade service/account failures to warnings or
report a fully configured package. Non-reversible actions record intent and
completion, and support idempotent retry rather than pretending SQL rollback
undoes service starts or account creation. Triggers require explicit native
recipes and ordered deduplication; unknown triggers still reject before mutation.

Diagnostics identify the package, phase, first unsupported operation and reason.
No skip-scripts mode and no hidden engine fallback.

### B. Guardian completion with verifiable external outcome

Add an optional systemd-unit completion source for externally started transient
service transactions. The human or caller starts the service; SPM only observes
it. Scope units do not provide a trustworthy executable exit status and cannot
serve as a success source.

Before approval, authenticate the system bus owner, associate the supplied service
unit with its ControlGroup, MainPID and InvocationID, and compare these with the
frozen attachment. Persist this invocation binding. Subscribe before resuming and
query the bound service after completion. A changed InvocationID, reconnect gap,
missing properties or unit disappearance is not success.

Wait for the entire original cgroup to become empty. Only a matching invocation,
successful Result, normal ExecMainCode and zero ExecMainStatus qualifies for
automatic successful handoff. Retain transient-unit result properties until
Guardian has recorded the outcome; service preparation guidance must require
retention rather than immediate collection/restart. SPM never creates the unit.

For plain --pid attachment without verifiable completion, keep Unknown and offer
a guided, scoped reconciliation command. Do not accept a caller-supplied exit
code or writable result file as evidence. Arbitrary already-running processes
cannot gain trustworthy historical exit status through pidfd polling.

After verified success, revalidate the complete approved SPM ownership set, then
release only those exact ownership records in one SQL transaction with a durable
filesystem-journal commit marker. Never import foreign ownership speculatively.
Preserve package records needed by remaining ownership; remove or mark partial
SPM package state consistently. Preserve captured originals in an audit archive.
Do not restore them over foreign files. A cleanup failure after SQL commit must
resume committed cleanup, never roll back external changes.

Failure/signal/interruption retains recovery evidence. A native reconciliation
pass can resolve SPM's own ownership automatically when all postconditions are
proved, while reporting foreign-manager failure separately; it must not claim to
repair the foreign manager database. Ambiguous changes alone retain the repair
gate, with exact reasons instead of a blanket manual requirement.

## Alternatives rejected

- Execute arbitrary maintainer shell: violates the agreed engine boundary and
  makes indirection/renamed engines bypass checks.
- Treat empty cgroup or vanished PID as exit success: loses failure information.
- Always auto-acknowledge repair: discards unverified ownership/database state.
- SPM starts a supervisor or foreign manager: violates observation-only Guardian.
- Full ptrace supervision of arbitrary managers in this change: substantial
  fork/exec/signal interaction and compatibility risk; a separate design would
  be needed if service coordination is unacceptable.

## Acceptance evidence

1. Realistic DEB and RPM script fixtures produce intended native actions; injected
   commands, substitutions, malformed helper arguments and unsupported branches
   fail before any package in the batch mutates state.
2. Test install/upgrade/remove and saved scripts; repeat after interruptions at
   action intent, action completion and SQL commit. Preserve foreign files.
3. Private systemd D-Bus fixtures cover success, nonzero exit, signal, unit restart,
   collection, bus loss, invocation mismatch and leader exit before workers.
4. Guardian success clears only approved SPM ownership without manual ack. Failure
   and unknown outcomes preserve backups and never fabricate success. Crash tests
   cover each journal/SQL transition.
5. Disposable privileged transient-service integration is explicitly user-started;
   no live package manager used. Exec tracing plus marker binaries proves no
   APT/DNF/RPM/dpkg/GPG execution on supported paths.
6. Full tests, strict Clippy, release build, focused independent review and local
   four-binary deployment follow the existing verification workflow. Public
   release/push is outside this change.
