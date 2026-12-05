# Application environments and installation recommendations

Status: implementation delivered in the working tree with partial acceptance. See `docs/application-environments.md` for actual support and the plan execution record for unverified or deferred requirements.

## Outcome
Applications can use compatible host libraries or a shared private dependency closure without replacing host libraries. Ordinary desktop applications remain accessible through the application menu. Installation recommends a justified environment for every application in one batch.

## Independent dimensions
- Runtime mode: Direct or Compatibility. Compatibility describes dependency selection, not a security guarantee.
- Permission profile: Normal, Restricted, or Strict. Normal preserves ordinary user access; it never grants root privileges.
- Resource limits: optional explicit memory, CPU and task limits, independent of permission profile. Do not carry forward fixed Full defaults as universal application limits.
- English CLI output, including reasons, confidence, permissions and unresolved requirements; text remains understandable without color.

## Compatibility contract
Reuse host providers only when architecture, ELF class, required symbols/versions and dependency relationships are compatible. Treat loader/libc and other coupled runtime components as coherent sets. Never implement unconditional host-first or private-first mixing. Record selected providers and provenance in a versioned immutable environment descriptor. Dynamic plugins, dlopen, 32-bit dependencies and inherited child environments need explicit coverage; unresolved requirements must be reported rather than guessed away.

Private dependencies reference the existing immutable package store initially. Reuse identical package objects across application environments; do not promise file-level or cross-origin deduplication until independently verified. Preserve references across updates and crashes; garbage collection must not remove objects reachable from installed or running environments. Separate writable application state from immutable payloads. Host provider changes require descriptor revalidation; use a compatible private fallback or report repair before launch.

Normal compatibility preserves user credentials, supplementary groups, session environment and ordinary network/device/file access. Sanitize loader-control variables according to the selected environment without discarding desktop session connectivity. Do not invoke package-manager engines. Steam-specific compatibility must coexist with its own runtime and host graphics stack; only declare support after real testing.

## Installation recommendations
A deterministic planner consumes resolved exact package versions, dependency compatibility, declared requirements, reviewed compatibility profiles and optional authenticated vulnerability evidence. It emits one recommendation per application: mode, permissions, limits, evidence, confidence, unresolved requirements and additional/shared disk estimates. Categories and names alone cannot prove required permissions. Package-provided declarations cannot silently grant elevated permissions.

Present one English batch plan before mutation. Users can inspect details, customize a package or exclude it. Persist their final selection with the installation. A GUI application uses the same descriptor from CLI and desktop launch. No automatic permission expansion after launch failure.

Ordinary recommendations may be accepted by -y. Known-vulnerable-version exceptions or explicit expansions beyond a saved policy require a specific persisted policy or explicit command option; -y alone is insufficient. Recompute the plan after customization and before download/install when resolution changes. A batch records per-application outcomes and shared dependency references; never claim cross-application atomicity that the transaction layer does not provide.

Security advisories are optional evidence, not a scanner or safety certificate. First provide a local advisory-provider interface and fixture-backed matcher. Enable production feeds only with verified authenticity, freshness, distribution package identity and backport-aware version semantics. Unavailable/stale/unknown evidence is visible and distinct from no matching advisory. Prefer a fixed version; containment never repairs a vulnerability. Do not emit fabricated vulnerability findings in normal operation.

## Desktop integration
Register eligible GUI applications with collision-resistant desktop IDs and preserved localized names, categories, icons, field codes, actions and file/URL associations. A trusted launcher loads the installed descriptor and forwards arguments without shell interpolation. Preserve executable paths rather than reducing arbitrary absolute paths to basenames. Scope registration to the installation scope. Handle DBusActivatable services explicitly: route activation through the environment when supported or report the limitation, never silently bypass isolation. Do not create GUI entries for services/CLI-only tools.

Publish descriptors, references and desktop registrations with recoverable transaction state. Removal deletes only owned registrations, retaining user data by default. Registration failures are recorded and repairable rather than ignored. Updates preserve application identity, selected policy and rollback references.

## Existing level migration
Existing None/Standard/Strict/Full execution policies and strict/full installer labels have different meanings. Preserve legacy behavior until an explicit migration translates stored metadata; never silently weaken protection. Remove the sandbox-run hardcoded Strict choice only when descriptor-backed dispatch is ready. Legacy ambiguous installs require an explanation and explicit migration choice. Keep CLI compatibility aliases with deprecation messages where unambiguous.

## Acceptance
A compatible app runs directly; an app with incompatible libraries runs with private shared providers; repeated installs reuse dependency objects; restricted launches enforce the selected permissions; all supported GUI entry points use the same descriptor. Unsupported kernel features fail visibly without silently dropping protection. Steam support remains experimental until graphics, audio, networking, controllers, child runtimes and supported 32-bit paths pass a real local test.
