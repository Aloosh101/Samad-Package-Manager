# MVP integration progress — 2026-12-05

Copyright (C) 2026 astech team
Contact: astech.iq@gmail.com

The MVP integration plan remains incomplete. The scope module introduces a validated
system/user application identity, separate storage roots and a peer UID mutation
check; the legacy system descriptor lookup uses the same system path. These are
building blocks only: daemon requests, plans, launcher publication, activation,
recovery and lifecycle operations have not been migrated to user scope. Do not
interpret these helpers as granting user-scope installation or as closing Task 1.

Focused verification: `cargo test --offline --locked -j1 --lib
package::environment::scope::tests` passed two tests on 2026-12-05. This does not
exercise daemon authorization, user home publication, or the end-to-end lifecycle.
No integration-wide gate or deployment was performed for this work.

Decision: retain the existing system descriptor location; reject UID 0 as a user
scope and require the authenticated UID to match for user mutations. Root user
scope is deliberately not inferred from environment variables. The helper is not
an authorization boundary until the daemon calls it with socket peer credentials.

Remaining work is all unchecked tasks in the MVP plan, including plan ownership,
CLI and desktop publication, durable recovery, update/removal/rollback, recommendation
and index changes, translation, acceptance fixtures, and final verification.

## Additional implementation in progress

- Entrypoint discovery is implemented as a non-publishing helper; it considers only
  the root object, checks executable modes and containment, and rejects ambiguous
  command names. It is not connected to activation or launcher publication.
- The recommendation path separates the generic runtime caveats from unresolved
  requirements and records the selected build and channel-selection basis.
- A process-local dependency-index cache is being added around authenticated inputs
  and trust revalidation. It does not use unsigned derived JSON as authority.

These changes have not yet been compiled or tested. User requested implementation
before tests; the lifecycle, transaction and integration work listed above remains
open. In particular, the unconnected helpers do not satisfy the beta gate.

The launch path now accepts a scoped identity, checks the caller for user scope,
and looks up that scope's generation and pending-activation record. The ordinary
sandbox lookup checks the caller's user environment before the system environment.
User activation and explicit launcher scope are still not connected. The index
cache obtains the repository refresh read lock without waiting, preventing a refresh
from mixing generations while indexing; contention fails closed for retry.

## System entrypoint work in progress

The system activation path now discovers root-payload commands, checks collisions,
records desired command identities in the pending activation and publishes wrappers
through the scoped runtime. Ownership records gate cleanup. New publication uses
no-clobber creation and preserves modified files; retained generation rollback
reuses activation. The explicit runtime scope is also used for newly generated
system environment desktop entries. These changes do not yet close transaction
recovery or desktop ownership requirements and are not approved for deployment.

`cargo check --offline --locked -j1` passed before the last small launcher and CLI
edits; no test has been run for the current implementation. The personal-scope
activation path remains intentionally disabled. Remaining work includes the full
user journey, durable removal/desktop recovery, PATH integration, bounded native
translation, acceptance fixtures, and the final gate.

## Capability/runtime follow-up

The implementation state above is superseded in relevant areas by
[the capability/runtime ledger](capability-runtime-implementation-2026-12-05.md).
System integration publication and removal now use the filesystem journal and
SQL commit markers. RPM capability preservation, managed virtual roots, deferred
Chromium runtime requirements and bounded native initialization are implemented
but untested. The full plan remains open, especially personal activation and the
acceptance gate. The latest user instruction forbids running tests at this stage.

## Authorized verification follow-up

The user subsequently authorized tests. See
[the verification report](verification-2026-12-05-capability-runtime.md) for actual
results, defects corrected and the distinction between available-suite success
and the still-open MVP acceptance requirements. No host application installation
or SPM deployment was performed.
