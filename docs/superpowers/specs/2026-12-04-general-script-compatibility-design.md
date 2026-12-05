# General package script compatibility and explicit overrides

Status: initial 0.4.5 implementation, with bounded fresh-DEB support. Runtime
verification and local deployment are tracked in the implementation ledger.

Delivery notes: isolated execution supports fresh, acyclic DEB environments on
Linux x86_64. Upgrade/removal/RPM general adapters remain unsupported. The host
exception is attached to a fresh local-DEB installation with explicit --system,
--allow-host-script and --acknowledge-system-risk flags, not a detached authorize
command; nonempty Pre-Depends is refused. The archive authentication exception
is independent (--allow-unsigned-local). See [current behavior](../../script-compatibility.md)
and the implementation plan for evidence and boundaries.

Copyright (C) 2026 astech team

## Intent and current behavior

Support ordinary distribution package lifecycle scripts without invoking
apt-get, dnf, rpm, or dpkg. Preserve automatic native action recipes where
available, add a general isolated execution path, and let an informed operator
explicitly authorize an unsupported script. Repository trust never silently
grants host execution.

Today `preflight_environment` compiles every lifecycle script into a limited
native action language. The Blender dependency `debconf` fails on shell source
(`.`) before execution. `run_script_in_sandbox` currently performs preflight
only; it is not a general script executor. Existing mount/chroot helpers are
not a sufficient boundary for running arbitrary privileged scripts.

## Execution paths

1. Native actions: supported recipes retain their reviewed behavior.
2. Isolated compatibility: run the package interpreter in a disposable private
   distribution filesystem assembled from authenticated, pinned payloads.
   Shell sourcing, functions, loops, and substitutions use that interpreter;
   SPM does not pretend to statically understand arbitrary shell programs.
   Helpers such as debconf must be provided with their real required runtime
   and private state, or reported as unsupported. No success-returning stubs.
3. Unsupported operations: stop and produce a structured report identifying
   package, version, repository, architecture, archive format, lifecycle phase,
   script digest, interpreter, failure, and intended execution boundary.
   The user can authorize an exact exception as described below.

Build the first complete adapter for Debian packages. RPM numeric lifecycle
arguments, interpreter declarations, and trigger semantics require their own
adapter and fixtures; no claim of universal support until they are implemented.
Never retry a failed script with broader permissions automatically.

## Preparation and isolation

Preparation must not run arbitrary scripts. Download, authenticate, extract,
classify, and persist the review first. Execution is a separate authorized
phase before activation.

Create a writable copy-on-write staging root, never write into shared immutable
objects. Provide a private /etc, /var, /run, /tmp, minimal /dev and private /proc.
Do not mount the host root, homes, package databases, service sockets, or daemon
socket into it. Use mount, PID, IPC, UTS, user and network isolation with a worker
that correctly forks for PID namespaces. Default networking is disabled.
Namespace root must not be host root. Drop host capabilities, inherited file
descriptors and session environment; enforce no-new-privileges, bounded output,
wall time, process count and storage limits. If the required boundary is
unavailable, fail without executing. A timeout or cancellation terminates the
whole worker tree, not only the shell process group.

Execute ordered lifecycle phases with adapter-specific arguments and package
state. Do not execute removal scripts during installation. Real missing helpers,
unsupported host services, ABI mismatches and cyclic bootstrap requirements
remain explicit errors. Changes to the dependency graph must follow reviewed
package semantics; do not discard dependencies merely because a name looks
like packaging infrastructure.

After success, validate generated files, symlinks, file types, permissions,
privilege bits and paths before sealing the resulting object. Record the
input graph, scripts, adapter version and output digest. Recheck runtime closure
against the resulting filesystem. Do not copy the whole staging root onto the
host. On failure, no activation; retain bounded diagnostics and recovery state.

## Explicit exception interface

`spm scripts inspect REQUEST_ID` displays the exact pending script and scope.

`spm scripts authorize REQUEST_ID --allow-unsupported-script` authorizes a
single attempt in the isolated compatibility worker. It bypasses the native
recipe limitation, not the isolation boundary. Display a red warning and require
typing the request ID in a real terminal. `-y` is not authorization.

For explicit system installations only, a separate command is proposed:

`sudo spm scripts authorize REQUEST_ID --allow-host-script --acknowledge-system-risk`

This permits direct host execution of that exact unsupported script with root
privileges. The warning must state plainly that arbitrary files, accounts,
services and data can be modified or deleted, credentials exposed, and complete
rollback cannot be guaranteed. Require typing `RUN ON HOST REQUEST_ID` in a real
terminal. Never infer this choice from normal installation, a trusted source,
an isolated exception, a configuration default, or `-y`.

The daemon checks caller privilege and issues a one-use grant bound to plan,
exact package/archive identity, script content, phase, interpreter, dependency
graph, scope and operator. Any mismatch, updated package, scope change, or a
different lifecycle operation requires fresh authorization. Persist consumption
before execution; an interrupted attempt is not automatically retried.
Uninstall and upgrade exceptions are separate decisions. Root scripts cannot
be reliably constrained by in-process checks; audit logs and backups are best
effort and must not be described as containment or guaranteed recovery.

Neither exception bypasses archive authentication, extraction safety, candidate
identity checks, transaction serialization, or checks that the requested
execution mode exists. An exception is permission to attempt execution, not a
promise of compatibility. Missing interpreters or distro helpers can still fail.

## Integration, messages and recovery

Plans contain script requests as structured data and distinguish ready,
awaiting-script-authorization, unsupported, failed and activated applications.
Do not show a normal zero-application table as the primary error. Report bytes
downloaded separately from objects successfully prepared. Remove generic advice
to use --system when the actual problem is an unsupported script.

Persist script results and authorization scope with installed generations.
Do not convert unreviewed private service registrations into host services.
Host execution leaves an explicit incomplete state on interruption and explains
that external effects may require manual recovery. Never activate an environment
whose required script phase failed or whose generated runtime closure fails.

## Required evidence

Tests must cover exact grant binding/replay rejection, cross-client privilege
checks, package upgrades changing digests, cancellation and daemon restart,
whole-tree termination, output/storage exhaustion, namespace failure, host file
and socket isolation, symlink escape, set-ID output rejection, and no automatic
host fallback. Test failure recovery separately for host and isolated paths.

Use authenticated archived debconf script fixtures with the actual sourced
helper and required interpreter dependencies; demonstrate configure behavior in
an isolated root rather than accepting the source instruction syntactically.
Then perform a non-activating Blender preparation/execution trial in a disposable
root, report every remaining unsupported requirement, and keep host application
installation for the user. Do not claim Blender support from synthetic fixtures
alone. Build/install SPM on the primary system only after the new path passes
its checks; never run the host override on the user's system as a test.

## Delivery boundaries

Deliver isolated Debian compatibility and its exact-grant UI first, then the
explicit host override with recovery/audit integration, then other archive
adapters. These are milestones of this design, not claims of current capability.
Implementation requires the reviewed specification and a concrete task plan.
