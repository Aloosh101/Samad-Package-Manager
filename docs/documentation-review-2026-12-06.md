# Documentation and installer review — 2026-12-06

Current user-facing guidance was reconciled with source before beta publication:

- README and architecture now distinguish the daemon coordinator, local CLI and
  session launch, central managed storage, retained descriptors and legacy shared
  personal cache. The fictitious per-home store/history diagram was removed.
- Installation documents the versioned five-binary beta, its actual architecture
  and GLIBC requirement, explicit boot enablement, staging mode and backups.
- Principles no longer promise complete rollback of arbitrary script effects,
  universal one-copy storage or implemented LAN distribution over a Unix socket.
- Illustrated English/Arabic guides explain repository selection, capabilities,
  download-before-activation preparation, runtime providers and content sharing.
  Space savings are labeled examples rather than application measurements.
- Self-update guidance distinguishes the default stable channel, explicit tags
  and the installer's separate SELinux/AppArmor startup checks. The updater's
  source URL was corrected to the actual Aloosh101 repository and regression-tested.
- Links in README and current documentation outside historical plan/spec folders
  were checked against local targets; no missing local targets were found.

The installer now requires a complete checksummed bundle, rejects unsafe
destinations, serializes live installs, retains backups and attempts restoration
on replacement/startup failure. SELinux contexts follow existing file-context
policy; AppArmor profiles/modes remain unchanged. Neither mechanism is disabled
or granted broad automatic permissions. Boot startup, repositories and package
installation remain explicit actions.

Eight temporary installer fixtures cover staging of all five assets, tampering,
missing/duplicate checksums, symlink ancestry/destinations, stale temporary links,
administrator unit preservation, partial-install restoration and the SELinux
restore/verify adapter. These do not constitute a real SELinux Enforcing or
custom AppArmor-profile acceptance test. Live host installation was not used as
an installer test.

Dated handoffs, development logs and plans remain revision-specific historical
records or intended work. Their old version numbers and test counts are not
silently rewritten as current release evidence. Current limitations remain in
the architecture, installation and beta release notes; this review is not a
new security audit of every source path or a universal compatibility guarantee.
