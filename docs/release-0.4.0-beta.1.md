# SPM 0.4.0 beta 1

**Your System. Your Packages. Your Freedom.**

Local development additions previously numbered 0.4.x were consolidated into 0.4.0 because the latest public release at the time was older than 0.4.0. All those additions are retained.

This is a prerelease for evaluation, not a declaration of universal package or
desktop compatibility. The package core version and CLI version are `0.4.0`;
the distribution tag is `v0.4.0-beta.1`. Workers expose their own protocol checks.

Read the illustrated installation and sharing guides:
[English](package-installation-flow.md) · [العربية](package-installation-flow.ar.md).

Included work:

- Authenticated repository planning, virtual RPM capabilities and reachable
  dependency solving, including fresh-root version backtracking.
- Verified host library reuse, shared immutable package objects and a coherent
  private GNU runtime adapter when its complete supported closure is available.
- Managed virtual paths, reviewed runtime policy, owned application entry points
  and retained activation/recovery generations.
- Removal previews and confirmation, metadata-only `--no-refresh`, and exact-byte
  unsigned-local consent using `INSTALL`.
- User-home link publication under the actual user identity, bounded metadata
  downloads and signed repository-date rollback checks.
- Deterministic native script actions and pure compound guards. Unknown commands,
  unsupported runtime probes and stale post-effect file predicates are rejected.

Known limits include personal-scope environment activation, full local-archive
planner integration, general lifecycle translation, RPM rich expressions and
regular CPIO hardlinks. Desktop compatibility depends on the application and
runtime requirements. Security policy never silently enables SUID or root scripts.

Only the Linux x86_64 binaries built and checked for this release are distributed;
other architecture builds are not implied. This is a GNU/Linux build from the
development host and references GLIBC interfaces through 2.39; compatibility
with older glibc distributions is not promised.
Use all five binaries from the same bundle. No primary-host application was
installed as a release test.

Release verification on 2026-12-06:

- 724 library tests passed; eight optional tests were excluded from the ordinary
  suite. Binary, command and removal-confirmation tests passed.
- Twelve focused native script compiler tests passed, including virtual absolute
  links, dangling links, compound guard associativity and rejected side effects.
- Strict all-target Clippy and the optimized five-binary build passed.
- Explicit temporary-fixture tests passed for private runtime execution with
  Normal and Restricted policies and signed DEB/RPM/SAM lifecycle operations
  without external package engines.
- Eight installer staging and SELinux adapter fixtures passed without live host
  installation. The installer preserves AppArmor policy, verifies required
  SELinux labels and refuses incomplete service startup; no test on a separate
  SELinux Enforcing host or all custom AppArmor profiles is claimed.
- Source is shipped with Cargo.lock, vendored dependencies and license files.
