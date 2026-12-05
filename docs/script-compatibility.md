# Package scripts and explicit exceptions

Current local version: **0.4.0**. See [current runtime/integration behavior and
limits](local-release-0.4.0.md); historical verification headings retain their
original version numbers.

SPM 0.4.0 treats authentication, script execution and application permissions as
separate decisions. `-y` never supplies an exception's typed confirmation.

## Bounded native initialization

Supported AST recipes can represent application command links, desktop entries,
text MIME databases and managed file modes, with phase/script provenance.
Redirection to supported output targets preserves descriptor order. Multi-action
scripts that would mask errors are rejected rather than silently changed to
fail-fast behavior. Unknown instructions are not skipped or replaced with success.

Native initialization operates on staged payloads. Activation owns published
command/desktop/MIME files through exact manifests and recoverable journals.
MIME magic/override/extension rules and existing binary-cache migration require a
complete adapter and currently block; the compiler does not fabricate a cache.
Recognized Chromium namespace guards become deferred runtime requirements.
AppArmor integration and SUID are separate decisions, not permission inherited
from environment approval. Unsupported native host integration cannot silently
fall back to private script execution. See [the implementation limits](capability-runtime-implementation-2026-12-05.md).

## Local archives

```bash
sudo spm install ./application.deb
sudo spm install ./application.deb --allow-unsigned-local
```

The client resolves the local path; the daemon snapshots the archive privately.
Verification and extraction use that same snapshot. DEB normally needs a trusted
`application.deb.asc`; RPM can use a detached or supported embedded signature.
The second command explicitly accepts a missing signature, requires typing
`INSTALL UNSIGNED` with the displayed SHA-256 prefix, and checks the full digest
on the daemon. A changed file or an existing invalid signature still fails.
The exception applies to one local DEB/RPM, never to SAM or repository metadata.
It does not authorize unsupported scripts. Successful package preflight records
consent in the root-only `local-archive-consents` state directory.

## Private compatibility execution

Native recipes remain the default. Unsupported fresh-DEB installation scripts
can produce a pending request during environment preparation, without executing:

```bash
sudo spm scripts inspect REQUEST_ID
sudo spm scripts authorize REQUEST_ID --allow-unsupported-script
sudo spm install APPLICATION
```

Type the complete request ID to permit one private attempt. Requests bind exact
authenticated archive identities, payload/script digests, interpreters, lifecycle
arguments, dependency graph, planning basis, private utility snapshot and worker
hash. Updated inputs require a new request. Authorization does not activate the
application; re-run installation to review the resulting environment.

The worker runs the declared interpreter, including shell sourcing (`.`),
functions and substitutions. It copies real system utilities and their libraries
and uses actual package helpers. SPM invokes no apt-get/dnf/rpm/dpkg engine for
compatibility and installs no fake success-returning engine commands. Missing
helpers and incompatible scripts still fail: this is not universal emulation.

Preinst precedes each payload; postinst follows it, using fresh-install Debian
arguments and maintainer environment variables. Private mount/network/IPC/UTS/
user namespaces, per-phase PID namespaces, private proc/state/temp, minimal
devices, cleared capabilities, seccomp, bounded tmpfs and cgroups apply.
Namespace UID/GID 0 maps to unprivileged host ID 65534; memory is limited to
1 GiB with swap disabled. Private output permissions are preserved. No host
root, homes, package databases or service sockets are mounted into the private
root. Namespace exit kills detached descendants. Generated special files,
privilege bits, escaping links and oversized output fail before immutable
publication. Output symlinks remain inside the object. There is no host fallback.

```bash
sudo spm scripts inspect REQUEST_ID
sudo spm scripts cancel REQUEST_ID
sudo spm scripts renew REQUEST_ID
```

Cancellation checks PID/start time/worker digest and signals through a pidfd.
Consumed attempts are never automatically replayed after failure or interruption.
Renew creates a new pending request for an unsuccessful attempt; review and
authorize it separately. Evidence is retained.

Initial general compatibility supports fresh acyclic DEB environments on Linux x86_64.
Generic RPM triggers/scriptlets, Debian upgrade/removal semantics, arbitrary
distribution helpers and complete foreign filesystem layouts are not covered.
Existing native recipes remain available. This does not certify Blender or Steam.

The daemon service requires delegated cpu/memory/pids controllers, with spmd in a
leaf subgroup and an empty delegated service root:

```ini
[Service]
Delegate=cpu memory pids
DelegateSubgroup=daemon
```

`sudo spm init --install-daemon` installs an idempotent delegation drop-in and
restarts the service on supported systemd versions. Local deployment does the
same. Self-update writes the drop-in and reloads systemd; restart spmd as its
result instructs. When upgrading from a four-binary release, run the current five-binary
installer to install all five binaries; the old updater cannot fetch the new
script worker. Re-running the installer also repairs an incomplete bundle. If required
namespaces or delegation are unavailable, no script executes.

## Explicit uncontained host exception

For a fresh local DEB only:

```bash
sudo spm install ./application.deb --system \
  --allow-host-script --acknowledge-system-risk
```

If the archive lacks a signature, add `--allow-unsigned-local` separately. Host
consent displays preinst/postinst and requires typing `RUN ON HOST` with the
archive hash prefix. The daemon matches the full archive and script digests.

These scripts run as root on the real system. They can change or delete arbitrary
files, services, accounts and data, expose credentials, invoke available tools,
and damage the system. The timeout/process-group cleanup is not containment for
arbitrary root code. Filesystem/SQL rollback cannot undo all effects.

The exception is bound to one approved fresh local-DEB transaction without Pre-Depends and consumed
before each unsupported phase. It does not waive verification, extraction,
conflict or dependency checks, or authorize other packages' scripts, replacements,
future upgrades/removals, sandbox/user modes or repository-wide fallback.
Supported native actions retain their checks. Initial explicit interpreters are
sh/bash/perl/python3. Root journals survive failures and interruption:

```bash
sudo spm scripts inspect-host ATTEMPT_ID
sudo spm scripts acknowledge-host ATTEMPT_ID --note 'What was manually reconciled'
```

Acknowledgement requires an exact typed phrase and records manual reconciliation.
It preserves evidence and leaves independent filesystem/Guardian recovery gates
in place. Inspect and reconcile those through their existing repair commands.
