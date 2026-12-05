# Runtime follow-up — 2026-12-06

## Reported Blender failure

The posted failure occurred during dependency explanation, before archive
preparation and before runtime compatibility selection. `requires_for_package`
matched a provider by repository, version and format without requiring its real
package name. A virtual provider such as an enhanced codec package could therefore
supply its dependency metadata for a different concrete package at the same EVR.
The lookup now requires the concrete package identity as well. A synthetic
same-version concrete/virtual collision regression covers the general category.
The live cached-index test now checks dependency evidence for Blender as well as
Fastfetch; counting a solved graph alone was insufficient acceptance evidence.

## Shell identity

The normal CLI path previously spawned an application and waited in a process
named `spm`. Process ancestry inspection could therefore report `spm` as the shell.
The CLI now replaces itself with the application when no namespace worker or
resource supervisor is necessary. It does not invent a SHELL value or spoof
process names. Library callers retain the explicit wait API. A subprocess test
checks that the invoking parent's PID is preserved. Namespace/resource workers
still retain the supervision required for their security/lifecycle semantics.

## Private core runtime

See `foreign-runtime-2026-12-05.md`. Its worker execution fixture found a real
mount problem: non-recursive binds of a session directory containing locked child
mounts can fail with EINVAL in a less-privileged mount namespace. Normal user data
and session directory binds now use recursive binds, preserving the underlying
mount restrictions. The managed root and shared object files stay read-only;
restricted policy still omits these normal-user data/session mounts.

## Local archive consent and DEB limit

Unsigned local archive consent now requires typing `INSTALL`. The full archive
path and SHA-256 remain displayed and the exact digest is still transmitted for
validation; terminal-only consent and rejection of `-y` as authorization remain.
This does not authorize host scripts or change the independent host-risk consent.

The provided Fluxer DEB's postinst was inspected as archive data only. It contains
command-availability tests, compound file/link/readlink conditions, alternatives,
compound/negated namespace tests with a SUID fallback, literal variable bindings,
and AppArmor dry-run/copy/load decisions. The current bounded native translator
cannot yet preserve the entire script's semantics. The DEB container itself is
not the failure. Unknown-condition errors now include the actual condition and
identify mentions of namespace/AppArmor boundaries, rather than only saying
"unmodeled condition". This is a diagnostic improvement, **not** a claim that
Fluxer initialization is now supported. No branch is discarded, fake probe result
returned, SUID granted, raw script executed, or AppArmor policy automatically
loaded to make this package appear installed. Full translation remains open.

## Verified results

- 711 ordinary library tests passed, 7 explicitly ignored; ordinary binary,
  integration and doc tests passed, including 3 terminal removal confirmations.
- Strict all-target Clippy and the optimized five-binary build passed. Cargo's
  existing conch-parser future-compatibility notice remains.
- The concrete/virtual identity regression and CLI exec parent-PID regression
  passed as part of the ordinary suite.
- Explicit private worker fixture passed in 2.06s with both Normal and Restricted
  policies, using only a temporary ELF cohort. Its earlier EINVAL mount failure
  was reproduced under syscall tracing and corrected, not skipped.
- Signed isolated DEB/RPM/SAM lifecycle without external engines passed in 26.27s.
- Authenticated cached-index regression passed in 207.50s: Blender 393 packages,
  Fastfetch 2, with dependency explanation checked for both. Fastfetch additionally
  excluded a glibc package and revalidated its loader feature evidence. Cache
  fingerprints remained unchanged. No application archive preparation or GUI
  startup was performed by this regression.

Logs are under `.superpowers/sdd/2026-12-06-runtime-followup/`. Earlier failed
native-worker and live-index diagnostics remain development evidence and are not
counted as passing acceptance checks.

## Local rollout

Installed all five matching 0.4.0 binaries through the authenticated atomic
rollout. Backup: `/var/backups/spm/local-20261205T211917Z` (UTC timestamp).
The privileged helper verified the running daemon inode and delegation; independent
checks confirmed all five installed hashes, root:root 0755 modes, version, worker
protocols and active daemon. Application files and activation state were not
modified by this rollout. No application was installed by this development work.
