# MVP beta: installation, activation and execution contract

Status: analysis and proposed requirements only; no fixes implemented by this document.
Copyright (C) 2026 astech team
Contact: astech.iq@gmail.com

## Purpose and evidence

Complete the ordinary user journey before expanding claims of universal package
compatibility. The reported sequence was search -> sudo install hello -> approve
-> Installed hello -> shell cannot find hello. Without sudo, interactive install
instead failed with Action 'plan' requires root. Source inspection explains both.
The later read-only snapshot had a retained hello generation without current.json;
do not assume the application is still active or reinstall it just to inspect it.

Confirmed implementation findings:

1. Environment activation publishes a descriptor, SQL record and eligible desktop
   entries, but no CLI entry point. A CLI-only package can be marked installed
   without becoming available by name. The shell's zypper suggestion belongs to
   command-not-found handling, not an SPM engine fallback.
2. Root ordinary repository installs enter the new environment planner. A normal
   user can enter the legacy interactive plan path, which the daemon rejects.
   A legacy user install backend exists, but is not the same reviewed pipeline.
3. Search preserves repository/version/architecture identities. The thirteen
   search results are not thirteen identical records. Distinct Fedora builds or
   Debian/Ubuntu records must not be collapsed into one indistinguishable row.
4. Source selection follows explicit/saved channel and priority before version
   preference; an older Debian candidate is not inherently a selection bug.
5. Search has a cached authenticated catalog, while SonameIndex::load reconstructs
   authenticated metadata for dependency planning. Reused archives do not imply
   no indexing work; indexing messages do not imply fresh archive downloads.
6. A generic dynamic-runtime warning is always put in descriptor.warnings and then
   fed into InstallFacts.unresolved. This lowers recommendation confidence even
   when no specific dependency failure was found.
7. Native AST -> NativeAction translation and systemd D-Bus execution already
   exist. General redirections, arbitrary shell programs, foreign distro helper
   runtimes, RPM lifecycle semantics and host integration are not all supported.
8. Existing tests cover important component/fixture boundaries, but did not prove
   that a fresh ordinary shell can execute the published command after installing
   through the default user and system environment flows.

Sources: src/cli/args.rs, src/daemon/mod.rs,
src/package/environment/{install,references,launch,recommend,resolve}.rs,
src/package/query/catalog.rs, src/index/mod.rs,
src/package/compatibility/{parser,executor}.rs, src/integration/system.rs,
src/package/install/user.rs, tests/independence/lifecycle.rs.

## Required behavior

- One scope-aware prepare/approve/activate/launch/update/remove model for ordinary
  repository applications. Scope, runtime compatibility, runtime permissions,
  installation script execution and archive authentication are separate decisions.
- `spm install APP` defaults to the authenticated calling user's scope.
  `sudo spm install APP` defaults to system-wide application availability.
  `--system` keeps its separate meaning: explicit host/FHS integration, root only.
  User scope does not imply a daemonless/rootless implementation in this milestone.
- System entry points live in /usr/local/bin; user entry points in the resolved
  user's ~/.local/bin. They invoke SPM's persisted environment with the original
  argv; they must not bypass provider selection or confinement via direct links.
- One application can expose several intended commands. Dependency tools are
  available inside its environment, not automatically exported to the host PATH.
- A trusted root-owned system launcher must not depend on a user-writable program
  path. User launchers must not let root write through attacker-controlled home
  symlinks: publish them as the authenticated user, or an equally strong mechanism.
- Preserve existing external commands. Same-scope collisions fail with exact
  ownership diagnostics; no silent overwrite. Explicit invocation by application
  identity remains possible. User overrides follow ordinary PATH precedence and
  are reported, not misrepresented as replacing the system package.
- Do not prepend raw store directories globally. Detect PATH readiness without
  assuming the caller's HOME under sudo. A child cannot edit its parent shell's
  environment. Offer an idempotent explicit shell integration step where needed;
  never silently edit arbitrary shell startup files. A missing PATH entry must be
  reported separately from a missing launcher.
- Installed means all required descriptor/SQL/CLI/menu activation steps completed.
  Failure must be recoverable and must not be reported as success. Retained caches
  and prepared objects alone are not an active installation.
- Upgrade, repair, rollback and remove preserve scope and own only their recorded
  entry points. Do not delete user replacements or another manager's files.
- Legacy global descriptors remain readable as system scope. User scope cannot
  replay system plans, another user's plans, or host-script consent. All authority
  derives from socket peer credentials, never a client-supplied UID or HOME.
- Recommendations show compatibility evidence, permission policy and security
  advisory evidence separately. Generic caveats are not unresolved dependencies.
  Unknown advisory data is not a clean security assessment.
- Cache derived indexes against authenticated inputs, configuration and trust
  state. Recheck time-dependent trust on reuse and never mix refresh generations.

## Script translation and the attached proposal

Expand the existing deterministic compiler rather than build a second translator.
Known native actions have explicit target paths, intent, phase and recorded results.
Translation must preserve control flow, errors and redirection semantics; unknown
is a coverage limitation, not proof of malice. Exact native action reports can be
reviewed in the normal plan without asking separately for every harmless action.

For raw scripts, reports distinguish intended/known actions, unanalysed effects,
observed private filesystem changes and policy-denied operations. No promise to
statically enumerate every possible path or undo arbitrary root effects. Do not
add a tracing subsystem or AI runtime just to make this report comprehensive.

Talking to systemd over D-Bus removes the systemctl subprocess, not systemd or the
privilege of managing a service. Only explicit host scope can apply host effects;
ordinary application environments do not forward private scripts to host D-Bus.

Keep native translation, private script compatibility and explicit uncontained host
execution distinct. Installation confinement is separate from application runtime
permissions. Unsupported helpers, cycles, pre-dependency ordering and foreign
loader requirements must remain visible; a sandbox cannot manufacture compatibility.

Claims such as 85% coverage, comprehensive path prediction, less disk than Flatpak,
or general Blender/Steam compatibility require evidence and must not be repeated
as measured facts. AI may assist development offline, never authorize execution.

## Scope boundary and acceptance

Core beta acceptance is a complete CLI-only lifecycle and a GUI entry-point
fixture in both scopes, including conflicts, failure recovery and cross-user
authorization. Then improve recommendation clarity and index reuse, then bounded
native recipe coverage. Each milestone must remain usable independently.

Not promised: arbitrary DEB/RPM scripts, arbitrary distro filesystem emulation,
foreign glibc/loader replacement, mixed 32/64-bit support, transparent GUI access
under strict confinement, an enabled vulnerability feed, or complete store GC.
These remain explicit limitations or separate future adapters, not silent workarounds.

See the matching implementation plan and docs/development-handoff-2026-12-05.md.
