# Native engine boundary design

Status: planned, not implemented. Owner/contact: astech team, astech.iq@gmail.com.

## Agreed requirement

SPM must never launch apt, apt-get, apt-cache, dnf, yum, dpkg, dpkg-query,
rpm, rpm2cpio, gpg or gpgv, or use their libraries/embedded engines as a
substitute for its own package engine. Recognized helper families such as
apt-*, dpkg-* and dnf-* belong to this restriction. Rust libraries implementing
formats, cryptography and dependency solving are allowed. Publisher repositories,
Linux interfaces, application dependencies and host system tools are allowed.

All SPM-requested install, upgrade, remove, query and refresh operations use its
own authenticated metadata, solver, downloader, parsers, ownership database and
transaction/recovery engine. Unsupported behavior fails before deployment;
there is no native-manager fallback, including a renamed legacy entry point.

Guardian observes an external process started by the user. It may freeze,
authorize, clean SPM-owned artifacts and resume that existing process, but must
never create or restart a native manager. One approval binds a transaction UUID,
a validated process identity and an exact ownership plan; it is not approval per
file and is not permission for any future process with the same PID or name.

## Safety boundary

Replace the current cooperative spawn gate with explicit attach to a safely
stopped external transaction. Do not promise transparent interception of every
write by arbitrary root processes: notification-only filesystem monitoring,
SIGSTOP after a write, and fanotify open permission events do not establish that
guarantee. Initial supported handoff requires a root-controlled dedicated cgroup,
all participants frozen and verified, and operator confirmation that the external
transaction has not started mutation. Ambiguous live processes are observation
only and cannot trigger cleanup. Inability to establish the safe boundary means
no handoff; it must not silently downgrade protection.

A cgroup is a trusted coordination boundary, not protection from malicious root.
External side effects are not generally reversible. Crash/failure preserves
backups, blocks conflicting SPM writes and requires reconciliation; recovery must
not signal a stale process or relaunch anything.

## Script compatibility

Keyword scanning is diagnostic, not enforcement. The default independent install
path must not execute arbitrary unclassified distribution scripts. Supported
integration is represented as typed actions, or an exact reviewed script recipe
bound to authenticated script content and package/source identity. Unknown or
engine-dependent scripts are rejected during whole-transaction preflight before
host integration or publication. No automatic regex translation and no command
shim pretending to be dpkg/rpm. Saved legacy removal scripts receive the same
preflight and may require migration before removal can proceed.

## System integration scope

Replace uname/lspci/lsmod through kernel interfaces and systemctl through D-Bus.
Keep the existing Rust sandbox worker. Move runtime wrappers to a Rust launcher.
Retain ldconfig, DKMS, initramfs and bootloader tools as explicit host integrations
for now; no unsupported claim that a cache reader replaces ldconfig or a CPIO
writer replaces dracut. Source builds and arbitrary user-run applications remain
separate executable workloads, not proof of package-engine independence.

No code execution, local installation, Git history rewrite, push or release is
authorized by writing this design. Preserve the current dirty checkout. Execute
only after the user's subsequent instruction.
