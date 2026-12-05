# Loader capability resolution — 2026-12-05

## Cause and implementation

`rtld(GNU_HASH)` is a loader feature, not a request to replace the host libc.
Previously only SONAME capabilities could receive host ABI evidence. Resolving
this feature therefore selected a foreign glibc provider, whose conditional RPM
requirements then blocked resolution.

The capability evaluator now recognizes this exact, unversioned loader feature
through a conservative static GNU-loader contract. It inspects the current
process's PT_INTERP, verifies that the canonical root-owned, non-writable file is
actually mapped executable by device/inode, checks matching ELF architecture,
GNU hash metadata, a core runtime SONAME and the GNU loader's GLIBC_2.35 version
interface. The latter is a deliberately conservative supported ABI boundary;
older implementations are not assumed incompatible, but are not certified by
this adapter. This is static implementation evidence, not a claimed execution
probe or a deduction from the distribution/libc package version.

The proof stores the exact loader path and content digest using the existing
HostAbi dependency evidence. Planning and runtime revalidation use the same
capability evaluator. Unknown or version-constrained loader features remain
unresolved. No dependency is erased from authenticated metadata, and no package
name exceptions, SUID grants or host package-engine calls are added.

This uses the existing environment library resolver: compatible host libraries
are preferred, otherwise compatible private libraries are selected from immutable
package objects. Runtime security restrictions remain separate from compatibility.

## Explicit limits

This change does **not** implement a coherent foreign loader/libc adapter or full
RPM rich dependency semantics. Those remain explicit failures, rather than being
made successful by putting incompatible files in a namespace. Application
preparation/activation/startup are separate acceptance stages from dependency
resolution. No real application is installed or started by these checks.

## Verification

Results and deployment evidence are recorded after checks finish in
`.superpowers/sdd/2026-12-05-loader-capability/`. The live cached-index regression
requires Fastfetch dependency resolution to succeed; diagnostic output alone is
not treated as success. Unit coverage includes unknown and versioned feature
rejection, evidence revalidation and digest tampering rejection.

Verified results: 707 ordinary library tests passed (6 explicitly ignored),
all ordinary binary/integration/doc tests passed, including the three removal
confirmation tests. Strict all-target Clippy passed. The optimized five-binary
build passed. The explicit authenticated-cache regression passed in 144.02s:
Blender resolved 393 packages; Fastfetch resolved 2, with no glibc package in its
closure and revalidated HostAbi evidence for `rtld(GNU_HASH)`. Repository cache
fingerprints were unchanged. No archive download, extraction, application
activation or application startup was performed by this regression.

The existing conch-parser dependency still emits Cargo's future-compatibility
notice; there were no Clippy warnings under `-D warnings`.

## Local deployment

Installed all five matching 0.4.0 binaries through the authenticated atomic
rollout. Backup: `/var/backups/spm/local-20261205T184915Z`. The privileged rollout
verified the running daemon inode, worker protocols, delegated controllers,
installed hashes and root:root 0755 ownership/modes. Independent unprivileged
checks confirmed all five hashes/modes, version, active service and worker
protocols. An additional unprivileged `/proc/<root-daemon>/exe` inode check was
permission-denied by the host; the same check had succeeded inside the privileged
rollout. No package installations, commits, pushes or public releases occurred.
