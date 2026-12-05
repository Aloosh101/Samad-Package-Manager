# Security and resolver review — 2026-12-06

Review targets are the current dirty checkout, not historical line numbers.
All prior modifications and untracked files are preserved. No primary-host exploit
was attempted, no application installed, no raw maintainer script executed, and no
commit/push/public release performed.

## 1. Privileged user-home mutations — confirmed, fixed

Creation formerly ran with daemon authority, followed home-directory components
and unlinked conflicting launcher names. Removal already checked the expected
symlink target, contrary to the report's outdated assertion, but still followed
parent paths and therefore lacked a complete privilege boundary.

Home operations now run in the matching sandbox worker after clearing supplementary
groups, setting the authenticated user's primary GID/UID, setting no-new-privileges,
clearing the environment, selecting `/` as cwd and marking all nonstandard inherited
FDs close-on-exec. Credentials are changed only in a fresh subprocess, never in a
thread of the daemon. Root dispatch checks the system account's home and a trusted
root-owned, non-writable helper and ancestry. The worker rejects root/mismatched UID.

Inside the ordinary-user worker, directory traversal uses pinned dirfds with
O_DIRECTORY/O_NOFOLLOW; creation and removal use symlinkat/readlinkat/unlinkat.
Creation never unlinks an unrelated existing file, even with --replace. Removal
only unlinks the exact package launcher target. A directory replacement does not
redirect a pinned handle. User-link failure now retains package data and database
records rather than proceeding to shared-cache cleanup.

Compatibility limits: symlinked home/.local/bin directory components are refused.
Legacy root-owned user directories may need explicit migration; there is no unsafe
recursive chown or root-authority fallback. A user can still race changes to their
own files under their own authority; this cannot turn the worker into a root writer.

The privileged regression uses a dedicated temporary chroot and private mount
namespace, with a synthetic passwd database and a root-only sentinel. It verified
ordinary-user ownership of a created link and preservation of the root sentinel
for both attack operations. Only trusted test code and fixture ELF libraries run.
The real home, system directories and package database are not fixture targets.

## 2. Metadata memory consumption — confirmed for specific paths, fixed

The non-progress network downloader already enforced 256 MiB. The progress path
and file:// branches did not. All now enforce bounded reads before extending the
accumulation buffer; oversized Content-Length is rejected before body collection.
The per-object global ceiling is 256 MiB. Debian downloads additionally use the
size from authenticated Release metadata; RPM primary downloads use authenticated
repomd size when provided. Cached compressed indexes are bounded when reused in
these update paths. Release cleartext verification also has a 16 MiB output cap.

Loopback HTTP tests cover advertised and unadvertised oversized bodies; file tests
and authenticated-size tests cover local input and early download bounds. These
bounds do not claim that aggregate index construction has negligible memory cost.

## 3. Signed metadata replay — confirmed risk, explicit compatible policy

Publisher Valid-Until remains mandatory when present. Duplicate/malformed dates,
future Date beyond 24h, expiry before Date, and metadata lacking both Date and
Valid-Until are rejected. During refresh the previous root-protected cache's
signature is verified without applying its expired freshness window, then its
Date is compared with the new authenticated Date. Backward or disappearing dates
fail before publication; the previous cache generation remains intact.

There is no unconditional maximum age for a dated, non-expiring distribution base
snapshot. The configured Ubuntu noble InRelease is dated 2024-04-25; silently
applying a one-year rule would break that legitimate immutable base. Administrators
may explicitly set `release_max_age_days = 30` (1..36500) in a Debian repository
configuration to require bounded age when Valid-Until is absent. Omission permits
dated immutable snapshots, while the refresh rollback check still applies. The
unscoped verification API retains a strict 365-day default. Repository health,
indexing and cached catalog validation use the repository's explicit policy.

Limits: first contact has no learned newer generation and cannot distinguish an
old authentic immutable base from a replay without an external freshness anchor
or configured age bound. Explicitly deleting/reinitializing the repository cache
also resets its learned baseline. This is not an absolute freshness guarantee or
a durable independent transparency log. Repository/channel/key migration may
require explicit cache recovery; SPM never silently disables signature/expiry checks.

## 4. Fixed root version in PubGrub — confirmed, fixed for unpinned roots

A synthetic transaction node now constrains the application root by its requested
range, instead of fixing the preferred version as PubGrub's immutable root.
Preference ordering still tries the preferred newest candidate, but the solver
can backtrack to an older satisfiable version. Explicit version targets remain
exact pins. Fresh environment preparation leaves the root version open within the
selected channel; existing-generation/upgrade targets and advisory-selected fixed
versions remain deliberate pins to avoid an implicit downgrade. A regression
checks both successful fallback and refusal to weaken an explicit failing pin.

## 5. Archive link compatibility — partially current, not a vulnerability

Regular RPM CPIO hardlink groups remain unsupported. They need validated group
identity/content/mode semantics through extraction and immutable publication;
removing that rejection alone would be unsafe/incomplete. This remains open.
Absolute symlinks are already accepted in Managed DEB/RPM extraction and resolved
within the composed virtual root. Host extraction deliberately refuses escaping
or absolute link behavior. No extractor check was disabled for this review.

## Fluxer acceptance status

Fluxer remains a general acceptance case, not a package-name exception. Complete
native translation of its alternatives/readlink/compound guards and independent
AppArmor integration is still open. Compatibility libraries do not grant root
scripts, SUID or host policy changes. These review fixes do not certify Fluxer startup.

## Verification and local deployment

Final exact-source checks and rollout evidence are appended after completion;
logs are under `.superpowers/sdd/2026-12-06-security-review/`.

The exact-source ordinary gate passed 720 library tests (8 explicitly ignored),
all ordinary binary/integration/doc tests, including the three removal confirmation
checks, strict all-target Clippy, and the optimized five-binary build. Earlier
failed cache validation caught a config-serialization compatibility regression:
a new optional field serialized as null changed old RPM provenance fingerprints.
It is now omitted when unset, preserving previous fingerprints. No signature or
provenance check was bypassed to reuse those caches.

The final compatibility correction was reverified: 720 library tests passed,
8 explicitly ignored, ordinary integration/binary/doc tests passed, strict Clippy
passed, and all five optimized binaries built. Explicit private-runtime execution
passed in 1.65s (Normal and Restricted), and the signed engine-free isolated
DEB/RPM/SAM lifecycle passed in 15.45s. These are temporary fixtures, not primary-host
application installation or certification of Fluxer.

The privileged-home attack requires local access to the daemon socket (for example
an authorized SPM-group user); it is not claimed as an unauthenticated remote
attack. The fix removes root filesystem authority from that reachable home path.

Final live cached-index regression passed in 150.59s after preserving unset-field
serialization: Blender resolved 393 packages and Fastfetch 2, with dependency
evidence checked and metadata fingerprints unchanged. The final authenticated
rollout reran the privileged disposable-root regression on the exact artifacts,
verified they did not change, then installed all five matching 0.4.0 binaries.
Backup: `/var/backups/spm/local-20261205T220254Z` (UTC). The rollout verified the
running daemon inode/delegation; independent checks matched all installed hashes,
root:root 0755 modes, CLI version, worker protocols and active service. Root-owned
victim preservation and ordinary-user link ownership passed again in 0.01s before
deployment. No application package was installed by these tests or rollout.
