# Capability and runtime verification — 2026-12-05

The user authorized tests after the implementation-only stage. This report
supersedes the earlier ledger's statement that this revision had not been tested.
Tests use synthetic packages, disposable filesystem roots, private buses and
transient test services. No applications were installed on the primary host; no
SPM binaries were deployed. No commit, push or release was performed. Privileged
fixtures used the system authentication dialog; no supplied password was written
to commands, source, fixtures or logs.

## Failures investigated and corrected

1. Existing native recipe acceptance fixtures omitted `set -e` despite depending
   on fail-fast multi-action semantics. They now state that contract explicitly;
   separate rejection tests retain the distinction from shell scripts that mask
   earlier errors. The implementation's rejection was not removed.
2. An RPM fixture incorrectly marked an unversioned Provide with `EQ`. It now
   exercises both a valid unversioned ABI Provide and a versioned virtual langpack
   capability. Malformed exact Provides remain rejected.
3. The self-cycle fixture supplied an unresolved package identity to a graph of
   selected providers. It now includes the selected repository and version.
4. The isolated lifecycle fixture lacked the trusted SPM executable required by
   the new published commands. The real built executable is copied into the
   disposable root. Collision and executable trust checks remain enabled.
5. A real managed-root test exposed premature ELF symbol-scope validation before
   newly selected host providers' transitive dependencies were expanded. The
   resolver now expands to the next fixed-point iteration before that validation.
   Missing providers still fail when selection is attempted; dependencies are
   never discarded to make a closure appear valid.
6. `strace` demonstrated an EPERM on a read-only bind remount because it omitted
   inherited `nodev`/atime flags. Managed remounts preserve the source restrictions,
   including explicit statvfs-to-mount conversion of the relatime bit. No mount
   or extraction validation was disabled.
7. The shell in the managed test inspected an inherited stdin socket with
   `getpeername` and was killed by the strict syscall filter. The filter permits
   this metadata query, while socket creation, connection and transmission remain
   outside the strict allowlist. Both ordinary restricted and managed-root tests
   pass with the filter enabled.
8. Strict Clippy identified cache type complexity, a filter/map idiom and helper
   placement after test modules. These were corrected without lint suppression.

## Added coverage

- RPM virtual capability identities, versions, epochs, architectures and actual
  providers; unversioned Provides cannot fulfill versioned requirements.
- Package/configuration/langpack requirements cannot be inferred from host ABI;
  unknown RPM features and rich dependency expressions fail explicitly.
- Absolute cross-object symlinks, parent traversal after a symlink, escapes and
  cycles are handled by the virtual path resolver.
- Native MIME output is deterministic and records globs, aliases and icons;
  unsupported rules/attributes leave existing output untouched.
- Failure-masking native scripts are rejected.
- A real managed application worker follows an absolute Python-style symlink to
  another package object, reads the expected bytes, cannot mutate the immutable
  target, cannot see the host sentinel and writes only into private temporary
  storage. The host dependency file and sentinel remain unchanged.

## Acceptance boundary

Passing available tests is not completion of the MVP plan. The planned
`mvp_activation` integration target does not yet exist; personal activation is
still disabled. No real Chromium, Python application, MKL-dependent application,
GPU integration or application-specific AppArmor policy was certified. The
unsupported adapters documented in the implementation ledger remain unsupported.
Synthetic engine-free lifecycle success does not establish support for arbitrary
package scripts or application startup.

## Results

| Check | Result |
| --- | --- |
| `cargo test --offline --locked -j1` | 697 library tests and both binary tests passed; eight special cases explicitly ignored by default |
| Strict all-target Clippy (`-D warnings`) | Passed |
| Engine-free signed DEB/RPM/SAM lifecycle | 1 passed, disposable bubblewrap root, 16.99 seconds |
| Restricted and managed application workers | 2 passed, 0.34 seconds |
| Private script worker lifecycle/replay/cancellation/many phases | 1 passed through delegated transient root service using optimized worker, 20.75 seconds |
| Frozen-cgroup attachment and retained-service completion | 2 passed, disposable child/service |
| Private D-Bus service jobs and failures | 1 passed |
| Private ELF symbol/provider fallback | 1 passed |
| `git diff --check` | Passed |

All eight tests ignored by the default suite were exercised explicitly. The
filtered child-process test result inside the library log is not counted again.
`cargo build --offline --locked -j1 --release --bins` passed for all five binaries
on the final source revision in 3 minutes 08 seconds. No binaries were deployed.
A read-only unit listing confirmed no transient test service remains loaded.

Logs: `.superpowers/sdd/2026-12-05-capability-runtime-verification/`.
The only remaining compiler diagnostic is the pre-existing future compatibility
warning for conch-parser 0.1.1; strict Clippy reports no warnings for SPM.
The guardian launcher's final reset-failed message refers to its test unit already
being unloaded after successful cleanup, not to a test failure.
