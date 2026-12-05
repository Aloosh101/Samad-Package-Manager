# Local SPM 0.4.0

**Your System. Your Packages. Your Freedom.**

This checkout is named **0.4.0** at the owner's explicit request. It contains the
current capability/runtime work implemented after the earlier local 0.4.5 build;
the lower version number does not restore old source or remove those changes.
Historical release notes, handoffs and test evidence retain their original
version labels. No GitHub release, tag, commit or push is part of this rollout.
Published release downloads and self-update can select a different build.

## Current behavior

- Authenticated RPM Provides preserve virtual names, versions, architectures and
  actual providers. Host ELF ABI evidence is distinct from package/configuration
  requirements; host libc is not replaced and dependency edges are not discarded.
- Managed roots resolve absolute/relative symlinks across package objects, share
  immutable libraries and preserve inherited read-only/noexec/nodev mount policy.
- Native script translation retains bounded redirection, conditions and failure
  semantics. SPM tracks system application commands, desktop entries and supported
  MIME outputs through ownership manifests and recoverable filesystem journals.
- Chromium namespace needs are deferred to runtime checks. SUID, AppArmor changes
  and root scripts require independent decisions and are not granted by accepting
  a compatibility environment. Unsupported requirements block activation.
- System activation/removal are wired to integration journals and SQL commit
  decisions. Scoped identities and launch lookups exist, but personal application
  plan activation/publication remain disabled. This is an experimental build,
  not a claim of complete MVP or arbitrary cross-distribution application support.

See [implementation details and unsupported adapters](capability-runtime-implementation-2026-12-05.md)
and [verified tests and corrected failures](verification-2026-12-05-capability-runtime.md).
The last full gate passed 697 ordinary library tests, both binary tests, all eight
explicit special cases, strict Clippy and the optimized five-binary build. That
gate preceded this metadata/documentation-only rename; the renamed build is
verified separately before installation.

## Local installation

Install the complete matching set: `spm`, `spmd`, `spm-sandbox-worker`,
`spm-runtime-worker`, `spm-script-worker`. The application worker advertises
`environment-v2` (the request parser retains v1 compatibility); the private script
worker advertises `private-debian-v1`. Do not mix workers from the prior build.

The local rollout builds offline with the locked dependency set, stages files
before service interruption, takes a root-only backup, obtains package/repository
locks and restarts the matching daemon. It verifies content hashes, root ownership,
0755 modes, worker protocols, the running daemon inode and delegated controllers.
The English manual is installed alongside the binaries. No application package or
raw package-maintainer script is executed by the rollout.

## Verified local installation

The first authentication request was cancelled without replacing installed files.
The owner authorized a retry and completed OS authentication. The retry installed
all five matching 0.4.0 binaries and all three manual pages, and started the matching
daemon successfully. Backup: `/var/backups/spm/local-20261205T173600Z`.

The renamed offline/locked release build passed in 3 minutes 46 seconds. Installed
`spm --version` reports `spm 0.4.0`; `spm ps` confirms the daemon is running.
All five installed hashes match the build artifacts, with root:root ownership and
0755 modes. The three installed manual pages match source bytes with root ownership
and 0644 modes. Worker protocol checks pass. The privileged installer verified the
running daemon inode and delegated cpu/memory/pids controllers; ordinary-user
access to `/proc/PID/exe` is denied by host policy. Verified daemon PID: 152988.

Evidence is retained in `.superpowers/sdd/2026-12-05-local-0.4.0/`, including
`deployment-retry.log` and `installed-verification.json`. The original cancelled
attempt's log is preserved. No application package was installed, no raw package
script executed, and no commit, push or public release performed.

The installer used was
`.superpowers/sdd/2026-12-05-local-0.4.0/deploy-local.py`.
The prior full implementation tests are documented separately; this metadata and
documentation rename was checked by rebuilding and querying the renamed artifacts,
not by claiming a new full test suite.

## Same-version maintenance follow-up

The later [RPM/removal/cache fixes](rpm-removal-cache-fixes-2026-12-05.md) were
verified and installed as local 0.4.0, with backup
`/var/backups/spm/local-20261205T175803Z` and matching daemon PID 159228.
This supersedes the earlier binary hashes/PID above. The installed search now
finds fastfetch in Fedora; removal/purge require preview approval and installation
accepts `--no-refresh`. Detailed evidence lives with that follow-up report.

## Loader capability maintenance

The loader capability adapter now records verified host evidence for
`rtld(GNU_HASH)` instead of unnecessarily selecting a foreign glibc provider.
See [implementation and support boundary](loader-capability-fix-2026-12-05.md).
This is not certification of complete foreign-runtime or application startup
support. The local maintenance build retains version 0.4.0.

Loader maintenance deployed locally on 2026-12-05; backup
`/var/backups/spm/local-20261205T184915Z`. All five installed hashes match the
verified build; the matching daemon is active. The loader regression and current
support limits are documented in the linked maintenance report.

## Managed foreign-runtime follow-up (2026-12-06)

The existing environment engine can now attempt a complete private GNU runtime
when the host cannot represent the payload, with a coherent libc/loader cohort,
read-only managed-root execution and repeated validation. It fails if private
libraries or supported initialization are missing; it does not certify arbitrary
foreign distributions. Concrete package metadata no longer comes from a virtual
provider at the same version. The unsandboxed CLI launch uses exec to preserve
its invoking parent, and unsigned local archive consent is now `INSTALL`.

See [verified results and DEB script limits](runtime-followup-2026-12-06.md).

This follow-up is deployed locally; matching binary hashes and active daemon
verified. Backup: `/var/backups/spm/local-20261205T211917Z` (UTC).

## Security review (2026-12-06)

User-home launcher mutations now run in an ordinary-user subprocess and use pinned
no-follow directory handles; unrelated files are preserved. Metadata download
buffers have streaming limits and use authenticated sizes. Non-expiring Debian
metadata has a date-rollback check and an optional per-repository age policy.
Unpinned dependency roots can backtrack to an older satisfiable version while
explicit version and upgrade targets remain pinned.

See [verified findings and remaining support limits](security-review-2026-12-06.md).

Security review fixes deployed locally with exact matching artifacts and active
matching daemon. Backup: `/var/backups/spm/local-20261205T220254Z` (UTC).
