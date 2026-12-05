# RPM ranges, removal review and cache-only installation

The installed local 0.4.0 build exposed an over-restrictive RPM Provides parser.
A read-only inspection of the current Fedora primary sources found 53 ranged
Provides in the first source and 20 in the second (GE/LE/LT). These are genuine
Provides, not an empty-EVR error or a failed mirror. Rejecting the entire source
prevented all catalog search, including `fastfetch`.

The parser now retains all five supported relations and their EVRs. Capability
index version 3 retains each Provide's relation separately from the owner package
version and architecture. The solver and dependency evidence use range overlap,
including inclusive/exclusive boundaries, epochs and RPM missing-release rules.
Unknown flags and versioned declarations missing an EVR remain errors. Nothing
is discarded or coerced to equality. RPM headers use the same relational model.

The overlap semantics were checked against upstream RPM:
https://rpm-software-management.github.io/rpm/man/rpm-dependencies.7
and https://github.com/rpm-software-management/rpm/blob/master/rpmio/rpmver.cc .
No RPM engine was executed.

Removal and purge now request a read-only preview from the daemon using its
kernel-authenticated peer identity. The CLI displays package/version/scope,
recorded removal paths, retained data and lifecycle limitations before approval.
No is the default; piped input/EOF cannot approve implicitly. `-y` explicitly
approves the displayed plan. System deletion rechecks its identity under the
same database write lock used to mutate state; changed plans fail for re-review.
User removals also verify a current scoped preview and preserve launchers replaced
by another party instead of unlinking them by filename alone.

`install --no-refresh` is carried through CLI/daemon install and plan paths.
Its scoped metadata policy holds a refresh read lock, rejects metadata fetch,
refresh and RPM mirror rediscovery entry points, and restores thread-local policy
on return/error. Existing authenticated cache checks remain active. Package
archive downloads are separate and still allowed. It neither cancels an existing
job nor permanently turns off independent scheduled refresh. The ordinary install
path already primarily consumed cached metadata; this explicit option enforces
that boundary rather than manufacturing an unconditional refresh in the default.

Fixtures cover actual ranged RPM XML forms, overlapping/disjoint boundaries,
cache-only rejection and reset, command-line parsing, preview identity changes,
and real CLI confirmation behavior against a private temporary IPC fixture.
No application installation/deletion or raw host script is used for verification.
## Verification results

- Full ordinary suite passed: 702 library tests, both binary tests and the then
  two removal IPC tests; five library cases and existing privileged integration
  fixtures remain ignored by default. Previously verified unrelated worker cases
  were not represented as fresh runs.
- The final removal IPC target passed three tests, including real pseudo-terminal
  rejection of `n`/empty input, affirmative `yes`, non-interactive refusal and
  explicit `-y`. These checks never execute a package operation.
- The explicitly ignored read-only live authenticated catalog test found
  `fastfetch` using current retained caches in 54.66 seconds.
- Signed engine-free DEB/RPM/SAM lifecycle passed inside its disposable root in
  16.14 seconds. No external package engine or real host application was used.
- Strict all-target Clippy passed; optimized five-binary release build passed in
  3 minutes 13 seconds. Help exposes `install --no-refresh` and `purge -y`.
- The updated English manual renders with groff; `git diff --check` passes.

Evidence: `.superpowers/sdd/2026-12-05-rpm-removal-cache/`.
The existing conch-parser future-compatibility warning remains. These results do
not close the broader personal-activation/MVP/runtime support gaps.

## Verified local rollout

The owner completed OS authentication; all five matching binaries and three man
pages were installed, retaining version 0.4.0. Rollback backup:
`/var/backups/spm/local-20261205T175803Z`.

Installed hashes match release artifacts; all executables are root:root 0755.
The privileged installer verified protocols, the running daemon inode and
controller delegation. Daemon PID 159228 is active and `spm ps` succeeds.
Installed help exposes `--no-refresh` and `purge -y`.

An actual installed `spm s fastfetch` request succeeded with two Fedora results:
`2.60.0-1.fc44` and `2.68.1-1.fc44`, both x86_64. This checks the installed client,
new daemon and authenticated cached primary parser, not merely a unit fixture.
The live check performed no repository refresh and no application install/removal.
The original implementation plan's unsupported runtime/personal activation items
remain open; no claim of application startup follows from catalog search.

No password was stored, no raw host package script was executed, and no commit,
push or public release was performed.
