# SPM architecture — 0.4.0 beta

**Your System. Your Packages. Your Freedom.**

This page describes current responsibilities and boundaries. Historical development
handoffs and dated verification reports describe their recorded revisions; they
are not declarations that every planned feature is complete today.

## Components and authority

```mermaid
flowchart TD
    CLI[spm: parse, review and confirm] --> IPC[Local Unix socket with SO_PEERCRED]
    IPC --> D[spmd: authorize package-management operations]
    D --> META[Authenticated metadata and dependency solver]
    META --> PREP[Download, verify and prepare environments]
    PREP --> ST[Central immutable package store]
    D --> DB[Central SQLite metadata and recovery journals]
    PREP --> ENV[Descriptors, provider views and retained generations]
    ENV --> ST
    PREP --> SW[Private initialization worker when explicitly authorized]
    CLI --> LOCAL[Local help, completions and session launch]
    LOCAL --> ENV
    LOCAL --> RW[Runtime or sandbox worker when required]
    RW --> ST
    RW --> HOST[Verified host library providers]
```

`spmd` is a privileged coordinator, not merely a file server. It authenticates the
caller using kernel socket credentials and applies action-specific authorization.
Socket access alone is not permission for a root transaction. It coordinates
repository updates, resolution, preparation, installation, removal and recovery.
Blocking work runs through the daemon's bounded dispatch paths.

`spm` is not a pure relay: it parses arguments, displays plans, collects consent,
generates completions and launches persisted applications in the invoking session.
Daemon-dependent operations fail when the daemon is unavailable; there is no
fallback that silently turns an ordinary user's command into a root installation.
Local help/completion and session launch do not all require a daemon round trip.

## Five binaries, distinct jobs

| Binary | Responsibility |
| --- | --- |
| `spm` | CLI, review/consent and local session entry points |
| `spmd` | Privileged package-management coordinator |
| `spm-sandbox-worker` | Validated sandbox launches; also the identity-dropped user-link helper |
| `spm-runtime-worker` | Validated application runtime wrapper path |
| `spm-script-worker` | Explicitly authorized bounded private initialization |

These workers are not independent package stores and do not grant the daemon's
root authority to applications. Install the complete matched bundle. The sandbox
protocol is `environment-v2`; the private script protocol is `private-debian-v1`.
A worker/protocol mismatch is an error, not permission to bypass isolation.

## Central payloads, separate application views

The managed package store is central. Each application descriptor identifies its
immutable objects and selected library providers. Two applications can reference
the same object without sharing writable application state or being forced to use
an incompatible library version. There is no managed payload store and history
database in every user's home.

```mermaid
flowchart LR
    A[Application A descriptor] --> LA[A SONAME view]
    B[Application B descriptor] --> LB[B SONAME view]
    LA --> OBJ[One immutable package object]
    LB --> OBJ
    LA --> HOST[Verified compatible host provider]
    LB --> HOST
    LA --> PRIVATE[A-specific provider when needed]
```

The main store uses format-origin/package-content identities. The project also
has file-level shared-library deduplication and legacy shared caches. These are
different code paths, so describing the implementation as literally one directory
for every storage operation would also be inaccurate.

The legacy personal backend stores payloads centrally under `/var/spm/packages`
and publishes command links under the authenticated user's `~/.local/bin` using
an identity-dropped helper. Home-directory symlink traversal and replacement of
unowned entries are refused. The newer scope-aware environment planner has scope
and ownership types, but personal-scope plan activation remains incomplete.

## Planning, formats and compatibility

SPM reads DEB/RPM/SAM metadata and archives in process using its own pipeline and
libraries. It does not invoke apt-get, dnf, rpm or dpkg as package-engine fallbacks.
Rust orchestration does not imply all dependencies are implemented in Rust;
compression, cryptography and bundled SQLite can include native code.

Authenticated repository records become concrete candidates and capabilities.
RPM virtual Provides retain provider identity, relation/version and architecture,
including non-SONAME names. PubGrub solves the reachable graph. Fresh unpinned
roots can backtrack across candidates; explicit versions and upgrade targets
remain deliberate constraints. Full RPM rich expressions are not supported.

Preparation downloads and verifies selected archives before final activation
approval. It checks scripts, manifest integration and runtime requirements,
retains immutable objects, and produces a reviewed plan. A prepared/cache object
is not an installed application. `--no-refresh` prevents metadata refresh while
retaining signature/freshness checks and allowing missing archive downloads.

ELF provider validation checks architecture, SONAME, required version/symbol
interfaces and the transitive closure. Compatible host libraries can be reused.
Non-core private providers can be selected independently. If host core runtime
compatibility fails, a managed GNU runtime requires a complete coherent packaged
loader/libc cohort and packaged providers throughout. Host glibc is not replaced.
Legacy ELF RPATH, emulation, dynamic plugins and incomplete closures can still
require an adapter or explicit failure.

At launch, a descriptor-specific SONAME view is passed through `LD_LIBRARY_PATH`.
In managed roots the view appears at `/spm-libraries`; absolute payload links and
interpreter paths resolve within that root. Providers and immutable identities
are revalidated. A matching name alone is not evidence of ABI compatibility.

See [the illustrated DEB/RPM flow](package-installation-flow.md) for the complete
sequence and a clearly labeled example of avoided duplicate library payload.

## Permissions, scripts and host security

Providing libraries and restricting application permissions are separate choices.
Direct execution can use validated providers; a managed root provides a coherent
filesystem/runtime view; a restrictive launch policy limits permitted resources.
Restricted and Strict currently share a conservative boundary in the environment
interface. Stronger worker modes require actual kernel facilities; unavailable
required namespaces, Landlock or delegated cgroups do not become a silent success.

The native script compiler uses an AST and a limited action language. Known
operations become tracked intents. Pure compound predicates preserve shell
associativity/grouping; unknown commands, unsupported substitutions, effects in
guards and unmodeled failure behavior are rejected. Filesystem predicates are
resolved in the managed root. A predicate after a prior effect is refused when
static action collection could otherwise observe stale state.

Private raw initialization requires its own exact, bounded authorization and
worker boundary. Approval of an environment or an unsigned archive does not
permit root maintainer scripts. Host script consent is a separate explicitly
reviewed path. Runtime namespace probes are not fabricated by running them in
an installation sandbox. SUID and host AppArmor integration are never enabled
as automatic fallbacks.

The installer respects the active SELinux/AppArmor policy. SELinux labels are
restored/verified using system policy; AppArmor profiles and enforcement modes
are preserved. Service startup is checked and failed installation attempts
restore the prior bundle. This is not a dedicated SPM confinement policy or a
claim that all custom policies permit all operations. See [installation](installation.md).

## Transactions, activation and recovery

Filesystem journals and database commit markers support recovery across interrupted
transactions. Managed activation retains generations and coordinates descriptors,
database state, command entry points and eligible desktop integration. A failure
is reported as incomplete/recoverable rather than an unconditional installation
success. Side effects of arbitrary host scripts cannot be promised a full rollback.

Retained generations, preparation requests and other applications pin shared
objects. Removing one application must not delete objects another live reference
needs. GC is conservative when retained metadata cannot safely establish that an
object is unused. Old generations consume real disk space until deliberately
retired; byte savings are not a universal fixed percentage.

External application discovery uses bounded filesystem observations and a separate
inventory; it does not adopt host package ownership or run foreign package engines.
The guardian attaches only to an explicitly retained external transaction; the
retired launch interface does not start another manager. LAN distribution is
planned, not provided by the local Unix socket.

## Default filesystem layout

```text
/var/lib/spm/
  metadata.db                    central metadata and ownership
  store/{origin}/{shard}/{hash}/ immutable package payloads
  environments/                  descriptors, library views and generations
  sandboxes/                     legacy sandbox state
  scripts/                       retained script data
/var/cache/spm/
  repos/                         authenticated metadata
  archives/                      downloaded archives
  packages/                      shared file/archive cache
/var/spm/packages/               legacy personal shared payload cache
/etc/spm/
  spm.conf
  repos.d/
  trusted-keys/
/run/spm.sock                    authenticated local endpoint
/usr/local/bin/                  matched five-binary bundle and owned global entry points
~/.local/bin/                    user-owned entry points
```

Configured state/cache paths and temporary fixture roots can differ. User-writable
application data is separate from these immutable payloads.

## Source map and support status

| Concern | Source |
| --- | --- |
| CLI and IPC | `src/cli/args.rs`, `src/cli/client.rs`, `src/daemon/mod.rs` |
| Authentication and candidates | `src/config/repos/`, `src/package/fetch/verify.rs`, `src/package/candidate.rs` |
| Capabilities and solving | `src/index/`, `src/package/capability.rs`, `src/package/solver.rs` |
| Managed environments | `src/package/environment/` |
| Native/private initialization | `src/package/compatibility/` |
| Storage and legacy personal installs | `src/package/store.rs`, `src/store/`, `src/cache/`, `src/package/install/user.rs` |
| Runtime worker boundaries | `src/package/sandbox/`, `src/bin/spm-*-worker.rs` |
| Host installer | `install.sh` |

Remaining limits include full local-archive planner integration, personal-scope
activation, general lifecycle support, RPM rich expressions, regular RPM CPIO
hardlinks and universal GUI/plugin compatibility. Dated verification reports are
revision-specific evidence; [beta release notes](release-0.4.0-beta.1.md) state the
checks relevant to this published snapshot.
