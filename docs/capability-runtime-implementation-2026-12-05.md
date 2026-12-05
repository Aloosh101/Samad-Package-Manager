# Capability and managed runtime implementation — 2026-12-05

This is an implementation ledger, not an acceptance certificate. Existing dirty
and untracked files have been retained. No application was installed, no raw host
package script executed, and no commit, push or release performed. The user's
latest instruction expressly deferred all tests. No tests were added or run for
these changes. Historical 0.4.5 results do not cover this source revision.

## Implemented

- RPM primary metadata and header parsing retain package, file and virtual
  Provides, their declared EVRs and provider architectures. Authenticated RPM
  indexes are reconstructed from verified primary data rather than trusting old
  derived JSON that dropped non-library Provides. Version constraints use the
  provided capability version, not the owning package's unrelated version.
- Dependency solving constructs real provider alternatives and retains evidence
  of the original requirement, selected provider, architecture and archive size.
  `glibc-langpack` is an ordinary capability resolved through actual metadata;
  it has no application-name exception and is never treated as a host library.
  Known RPM format features are explicit engine capabilities. Unknown features
  and rich Boolean expressions fail rather than disappearing from the graph.
- Only verified ELF ABI requirements may be satisfied by compatible, root-owned,
  non-writable host libraries with retained content digests. Package names,
  configuration requirements and language packs are not inferred from ABI
  availability. Evidence is revalidated at activation and launch.
- Managed extraction preserves absolute symlinks without following them while
  writing payloads. Virtual-root resolution handles absolute and relative links
  across immutable package objects, bounds link traversal and rejects escape,
  dangling references, reserved paths and conflicting object contents. Host
  extraction retains its stricter link policy.
- The managed runtime uses a private mount namespace and tmpfs directory tree,
  with read-only bind mounts of immutable payload files and compatible shared
  libraries. It enters a private root and PID/proc view, closes inherited file
  descriptors and retains runtime hardening. Normal permission policy exposes
  the authenticated user's home/session explicitly; restrictive policy does not.
  Supplying libraries is independent of granting application permissions.
- The existing AST translator now models output redirection, failure propagation,
  application links, desktop registration, bounded MIME registration and managed
  file modes. Unsupported control/error semantics are rejected. Native action
  provenance includes phase and script digest; private-script preparation skips
  only exact phases already translated and applied to private payloads.
- Recognized user-namespace guards become deferred runtime requirements. The
  preparer does not execute unshare or pretend it succeeded. Actual runtime
  probing belongs to the trusted launch worker. SUID and AppArmor changes are not
  automatically authorized. Host restrictions and incompatible restrictive
  permission policy block activation/launch with a reason.
- System command, desktop and MIME publication now records exact file digests and
  modes, checks collisions before activation and uses the existing durable
  filesystem journal. Database commit markers determine crash compensation.
  Pending activation retains the complete publication intent. Removal uses the
  same publication mechanism, journals descriptor retirement and commits removal
  in SQL with the journal marker. Replaced external files are preserved.
- Native desktop cache generation reports malformed inputs. The bounded MIME
  compiler produces deterministic text databases, rejects unsupported elements
  and attributes before publication, and does not fabricate a binary cache.

## Important limits and remaining work

The complete MVP plan is **not complete**. Personal-scope plan activation and
publication remain deliberately disabled. Scoped identity, lookup and storage
helpers alone do not implement the personal install journey. Full ownership,
update/removal/rollback and recovery behavior still needs acceptance coverage.

The MIME adapter supports bounded glob/relation/icon/text rules, not magic,
XML-name matching, arbitrary extensions, deletion/override or duplicate type
merging. Existing binary MIME caches require a complete migration/compiler
adapter; publication blocks rather than leaving a stale binary cache. Unknown
script actions, divergent runtime-guard branches and root host integration remain
unsupported. Generic raw RPM script execution has not been introduced.

The runtime does not substitute a foreign libc for the host's libc. Foreign core
ELF payloads that would shadow the verified host runtime are rejected. Only
explicit shell interpreter adapters are supplied; missing Python/Perl interpreter
and module environments require a complete adapter. GPU/device integration is
not certified. A worker namespace probe cannot certify executable-specific
AppArmor policy or successful application startup. No app startup was attempted.

Provider ordering now considers archive size for otherwise equivalent candidates,
and retained dependency evidence identifies the responsible chain. This is not a
proof that any particular MKL dependency is unnecessary. No authenticated package
trace proving the reported large MKL chain was available in the inspected project
records; necessary dependencies were not discarded. Full graph cost optimization
and real-chain diagnosis remain open.

Recommendations, authenticated in-process index caching and deterministic native
translation have implementation changes, but the plan's final integration gate,
translation acceptance fixtures and persistent indexing work remain outstanding.
No claim of complete application operation follows from resolving an earlier
extraction or dependency error.

## Verification boundary

`cargo check --offline --locked -j1` passed after the runtime, capabilities,
activation, journaled removal and final MIME attribute validation changes
(final check: 5.31 seconds). This checks Rust compilation only. No tests,
Clippy, release build, host installation or runtime smoke tests were performed for
this revision. The compiler reports the existing future-incompatibility warning
for conch-parser 0.1.1.

## Design references

- RPM tag definitions: https://rpm.org/docs/latest/manual/tags
- RPM rich dependencies: https://rpm.org/docs/latest/manual/boolean_dependencies
- Shared MIME database format: https://specifications.freedesktop.org/shared-mime-info/latest-single/
- Chromium/AppArmor requirements: https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md
