# Repository channels and external application discovery

Approved intent: replace public family/newest strategy switches completely with repository identities/priorities, persist application sources, and replace system package-database sync with read-only filesystem discovery. Implement inline; retain unrelated work. User requested implementation before tests.

- [x] Remove old install/upgrade CLI switches and reject old daemon parameters. Add --repo for explicit application selection/channel change; priority selects the default repository, version comparison stays within it. Preserve stored source for subsequent preparation/upgrades; unavailable pins fail visibly, no fallback.
- [x] Preserve explicit plans, policy and repair safety across channel changes (including downgrade). Keep host/legacy migration limits explicit. Add priority editing and show priorities in repo inventory.
- [x] Replace sync with bounded, non-executing desktop/executable discovery. Store observations separately from package ownership. UID-scoped local/user discovery and authenticated root system discovery; no automatic traversal of other users' homes. Merge duplicate launch targets, preserve uncertain metadata, distinguish absent/inaccessible roots. --prune removes observation records only.
- [x] Update help/docs/version, test repository selection/pinning/channel changes and discovery duplicates/symlinks/unreadable paths/managed exclusion; run suite, signed lifecycle and Clippy; review before local deployment. Never install a test application or publish a release.

Discovery is inventory, not a package solver or ownership authority. It must not execute payloads, infer dependency satisfaction, import package-manager databases, follow arbitrary directory symlinks, or scan the whole filesystem. Explicit user search paths use the caller's privileges.

## Verified execution

Implemented inline in the existing dirty checkout; no reset, commit or public
release. Final offline locked suite passed (668 library tests plus binary/CLI
checks), signed isolated lifecycle passed, all-target Clippy with warnings denied
passed, optimized four-binary release built, shell syntax and diff whitespace
checks passed. Review found a file-link scope escape and stale-plan downgrade
replay; both were corrected, regression-tested and rechecked by the reviewer.

Installed locally as 0.4.4 after user system authentication. Matched all four
installed binary hashes/ownership to release artifacts; verified installed help,
active matching daemon, spm ps and repository-priority output. Backup retained at
`/var/backups/spm/local-20261204T192708Z`. No host application installed, no live
channel priorities changed, and no real user/system discovery scan was launched.

Scope: --repo is the reviewed application-environment path; host/local/legacy
installations require explicit migration and reject it. Discovery records are
untrusted observations, not ownership, dependencies or provenance certificates.
Existing former imported package records were not deleted automatically.
