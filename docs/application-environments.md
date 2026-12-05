# Application environments

The known CLI entry-point/user-scope gaps and proposed MVP acceptance contract are
tracked in [the 2026-12-05 specification](superpowers/specs/2026-12-05-mvp-beta-integration.md)
and [implementation plan](superpowers/plans/2026-12-05-mvp-beta-integration.md).
System command publication, journaled integration/removal and managed runtime
work are now implemented; personal activation and full MVP acceptance remain
open. See the [current implementation ledger](capability-runtime-implementation-2026-12-05.md)
and [verification report](verification-2026-12-05-capability-runtime.md). Historical
context and verified earlier 0.4.5 rollout evidence: [development handoff](development-handoff-2026-12-05.md).

Private lifecycle execution and independent local/host exceptions are described
in [script-compatibility.md](script-compatibility.md). Initial general lifecycle
support is limited to fresh DEB environments; unknown helpers can still fail.

The application-environment path separates dependency compatibility from security permissions. The CLI is English. This is an experimental local 0.4.0 implementation; validating the working tree does not update an installed daemon or worker. Worker-backed launch requires a trusted root-owned worker with the matching environment protocol.

## Managed roots and runtime requirements

RPM virtual capabilities and their declared versions are resolved through real
providers. Only verified ELF ABI evidence can reuse host libraries; a package or
configuration requirement is not deleted merely because a related library exists.
Managed absolute symlinks resolve inside the union of package objects. Immutable
files and shared libraries are bound read-only, preserving inherited mount flags.

Chromium user-namespace guards are deferred to actual runtime checks. A successful
preparation sandbox probe is not substituted for application runtime support.
Restricted policies incompatible with nested namespaces, missing runtime adapters
and host AppArmor requirements block explicitly; SUID and host policy edits are
never automatically granted. Compatibility approval is independent of root-script
consent. The available synthetic tests do not certify Chromium or arbitrary apps.

## Installation

System repository installs using the ordinary `sudo spm install NAME` form prepare an application environment. Multiple names share one approval screen:

```sh
sudo spm install kate steam
sudo spm install --auto-environment kate
sudo spm install --resource-limits 2048,200,256 example-app
```

Preparation downloads authenticated archives and inspects payloads before approval. It populates immutable cache objects; it does not activate the applications yet. Dependencies are selected using exact authenticated archive identities. The summary shows inspected compatibility evidence, confidence, unresolved dynamic requirements, reused objects and additional payload bytes. These byte counts describe cache/payload objects, not an exact prediction of network traffic or filesystem allocation.

At the prompt, `details` displays the descriptor, `exclude NAME` removes an application from activation, and `restrict NAME` selects confinement. `-y` accepts ordinary recommendations. It cannot override a known-vulnerable build. Failed preparation of one application is reported independently of the prepared applications.

Host-integrated packages such as services with account/service setup may not be eligible for a nonhost environment. Their host-mutating script actions are rejected before activation. Supported linker-cache recipes use the private provider view without changing the host linker cache. Bounded application-link, desktop/MIME and file-mode actions are translated into tracked private operations; unsupported syntax or semantics fail preflight. This does not imply support for arbitrary maintainer scripts or distribution trigger frameworks. Use the existing native host transaction path explicitly when host integration is intended:

```sh
sudo spm install --system SERVICE_NAME
```

Explicit legacy options (`--sandbox`, `--smart`, replacement overrides), local archive installation and existing unprivileged user installs retain their existing paths. Environment planning rejects combinations with those legacy modes. `--repo NAME` selects an enabled source and persists it for later upgrades. New unpinned choices use channel priorities; the plan displays exact repository, version and architecture. Changing source requires an explicit new selection; a downgrade is shown in the plan. See the repository-channel section in [usage.md](usage.md). The new system environment endpoints require an authenticated root caller.

## Runtime and permissions

- **Direct**: inspected providers are supplied by the host. The application still has a persisted descriptor and packaged executable.
- **Compatibility**: one or more private library providers are needed. Compatible host providers are reused and private package objects are shared between applications. This is not a security boundary.
- **Normal permissions**: ordinary user identity and reviewed session/network access are retained. Direct launch retains ordinary user access; managed-root launch exposes the authenticated home/session, minimal devices and selected library/configuration bindings. Arbitrary host paths and GPU/device adapters are not automatically exposed. New privileges through set-ID execution are disabled. Applications never launch as root.
- **Restricted permissions**: currently a conservative strict-worker policy. No network or home access, no writes outside a private `/tmp`, explicit read/execute access to system runtime paths and selected store objects, and seccomp filtering. Many GUI applications will require further application-specific permission support. It is not advertised as a transparent GUI sandbox.
- **Strict permissions**: reserved in persisted policy; currently uses the same conservative worker policy as Restricted. This release does not claim two distinct new confinement implementations.
- **Resources**: no application limits by default. `--resource-limits MEMORY_MIB,CPU_PERCENT,TASKS` requests explicit limits per application; 100% means one CPU core. Cgroup delegation must be available or launch fails visibly. Legacy Full defaults are not inherited by Normal compatibility launches.

Loader selection checks architecture, SONAME, GNU symbol versions, versioned symbol identities and the selected closure's imported/exported symbols. A missing unversioned host symbol can select a compatible private provider. The actual host ELF interpreter is recorded and revalidated. A foreign core runtime that cannot be coherently paired with the host interpreter is rejected; arbitrary foreign glibc/loader replacement is not implemented.

Dynamic loading, plugins, graphics-driver interfaces, hardcoded distribution filesystem paths, multiple ELF classes and application-owned container runtimes need additional recipes/testing. The generic environment is not a reconstructed distribution filesystem. **Steam is experimental and has not been certified by a real GUI/GPU/controller test.** Unsupported mixed 32/64-bit closures are rejected rather than accepted by name alone.

## Desktop entry points

Eligible Application desktop entries receive collision-resistant IDs and launch through `spm sandbox run --scope system NAME -- EXECUTABLE ...`. Executable paths, arguments, field codes, names, translations, icons and actions are preserved. The same saved environment is used by CLI and menu launch. Files and URLs are forwarded through desktop field codes.

D-Bus activation is explicitly disabled in imported entries and falls back to their Exec launcher, with an installation notice. General D-Bus service activation rewriting is not implemented. Original desktop IDs/default associations are not overwritten. Applications without desktop entries do not receive artificial GUI shortcuts.

## Updates, repair and rollback

The ordinary `spm upgrade` path updates descriptor-backed applications through their environment plans rather than deploying their payloads into host paths. Updating a descriptor-backed application preserves its existing Restricted/Strict policy and resource limits. An interrupted activation leaves `activation.json`; launch is blocked until the recorded operation is completed:

```sh
sudo spm sandbox repair NAME
spm sandbox list
sudo spm sandbox rollback NAME GENERATION_HASH
```

Retained generations live under `/var/lib/spm/environments/NAME/GENERATION_HASH/`. Rollback reuses a retained generation and preserves a stricter current policy. If a host provider changed, integrity revalidation may require preparation of a new plan instead of rollback. Explicit channel changes can select a different archive family after full preparation and approval. Existing legacy/non-environment installations require an explicit migration decision; they are not overwritten automatically.

Removal journals the activation and unchanged owned command/desktop/MIME files with the SQL ownership decision, preserving externally modified files and user data. Unsupported MIME migration blocks before publication. Generations and their shared package objects remain pinned conservatively, including prepared/abandoned plans. Automatic retirement/expiration of these generations is not implemented yet; this trades disk reclamation for recovery and running-process safety. Do not remove retained objects manually while applications may be running.

## Optional advisory evidence

There is no enabled external vulnerability feed and no claim of comprehensive scanning. By default the CLI reports unknown evidence. Operators may provide a root-owned, non-writable `/etc/spm/advisories.json` with trusted non-writable ancestry:

```json
{
  "source": "Operator-reviewed distribution advisories",
  "generated_at": 0,
  "expires_at": 1,
  "records": [{
    "repository": "vendor-repository",
    "package": "example-app",
    "architecture": "amd64",
    "assessed_versions": ["1.0-2vendor1"],
    "affected_versions": ["1.0-1"],
    "advisory": "EXAMPLE-ONLY",
    "fixed_version": "1.0-2vendor1"
  }]
}
```

The timestamps above are deliberately expired examples. Use actual reviewed validity timestamps and records. Exact repository, architecture and distribution-build versions prevent treating an upstream version comparison as proof about vendor backports. Only explicitly assessed versions can yield NoMatch; unknown and expired evidence remain distinct. The planner prefers a listed fixed build only when that exact authenticated candidate exists in the same repository/architecture/format. All dependency objects are checked again against current operator evidence at activation. Known-affected builds are blocked; isolation does not repair their vulnerability.

## Verification of the 0.4.3 working tree

The offline locked suite passed with 658 library tests, plus binary/CLI tests.
The explicitly enabled C fixture verified private-library fallback for a symbol
missing from the host, including two importing executables and an unrelated
exporter. The signed DEB/RPM/SAM lifecycle fixture passed without package-manager
engines, including injected activation failure, repair and environment-preserving
upgrade. An ordinary-user Linux worker fixture verified denied home-file reads,
private temporary writes and separate UTS/network namespaces. All-target Clippy
with warnings denied and `git diff --check` passed.

These fixtures do not certify a real GUI/menu/file-association workflow, delegated
cgroup limit enforcement, Steam, graphics drivers or mixed 32/64-bit runtimes.
Those acceptance tests remain outstanding. The worker fixture is explicitly
ignored by the default suite because it requires Linux namespaces and Landlock;
it was run separately on this development machine.

## Channel/discovery validation — 0.4.4

The final offline locked suite passed with 668 library tests plus binary/CLI
checks. The signed isolated lifecycle covered repository priority changes,
explicit channel downgrade, pinned upgrades, disabled-source failure, stale
ordinary plan replay rejection, pending activation repair and an explicit
DEB-to-SAM transition. Discovery fixtures covered duplicate launchers, bounded
metadata, non-execution, scope-fenced file links/executable targets, unresolved
wrappers and observation-only pruning. Strict all-target Clippy passed. The final
read-only review's scope and stale-plan findings were corrected and rechecked.
These checks do not certify Steam, arbitrary GUI applications or new kernel
capabilities; the runtime limits above remain in force.
