# Coherent managed GNU runtimes — 2026-12-05

## Decision

Extend the existing ELF environment resolver and virtual-root worker. Try verified
host providers first. If the host cannot satisfy the ELF closure or safely
represent its core payload, attempt a complete private GNU runtime. This is
compatibility selection, independent of Normal/Restricted/Strict permissions.

The private attempt selects every library from immutable package objects, never
from host library directories. It includes the kernel's PT_INTERP loader and
checks ELF architecture, SONAME, version interfaces and each executable's process
symbol scope. The supported architecture is the current process architecture;
there is no automatic emulation. GNU libc/loader components must have the same
repository, package format, architecture and exact package version. Separate
non-glibc components such as libgcc are not incorrectly forced to the libc version.

A descriptor records `foreign_runtime` and requires Compatibility mode, a managed
root and no host library providers. The worker binds the selected loader at the
requested absolute interpreter path inside the private root. All payload/library
binds remain read-only, nosuid, shared from the immutable store. Host libc and the
host filesystem are not replaced. Normal and restricted runtime policies retain
their separate meanings; this adapter grants no host script or root authority.

Before publication and launch, validation reconstructs the private bindings,
checks cohort provenance, object/provider hashes, selected SONAMEs, dependency
interfaces and process symbol scopes. Missing libraries, stale bindings, changed
content, mixed cohorts/architectures or attempts to select a host provider fail.
The existing worker revalidates before entering namespaces. Importing a host
shell/interpreter into a foreign runtime is rejected; package interpreters and
their modules must be supplied by the closure.

Dependency explanations for private runtimes use actual selected package
providers rather than claiming that a host ABI provider will run in the private
root. Unknown requirements remain errors; no dependency is deleted.

## Support boundary

This adapter consumes a **complete authenticated package closure**. It does not
invent missing libraries or weaken RPM rich dependency handling to obtain one.
If metadata solving or package initialization is unsupported, preparation still
fails. A complete ELF closure is not a promise that dynamically discovered NSS,
graphics, plugin or language module dependencies work. Kernel ABI requirements,
foreign CPU emulation, arbitrary distro service setup, and mixed-version GNU
runtime cohorts remain unsupported. Private-runtime tests use temporary copies
of host ELF fixtures, not an installed foreign distribution or a real GUI app.

## Verification and deployment

Fresh results are recorded below after the focused tests, ordinary full suite,
strict Clippy, release build and explicit private-worker execution fixture finish.
No primary-host application installation, raw maintainer-script execution,
package-engine fallback, commit, push or public release is part of this change.

The 2026-12-06 follow-up verified 711 ordinary library tests, strict Clippy,
optimized binaries and an explicit private-runtime execution fixture in Normal
and Restricted modes. The fixture uses temporary ELF copies with distinct content,
not a certification of an arbitrary foreign distribution/application. Its first
execution exposed a session-directory recursive-bind defect, corrected before
acceptance. See `runtime-followup-2026-12-06.md` for results and remaining limits.
