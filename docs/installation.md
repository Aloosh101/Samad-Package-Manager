# Installing SPM 0.4.0 beta

**Your System. Your Packages. Your Freedom.**

Local development additions previously numbered 0.4.x were consolidated into 0.4.0 because the latest public release at the time was older than 0.4.0. All those additions are retained.

The public beta is `v0.4.0-beta.1`; the CLI reports core version `0.4.0`.
Install all five matching binaries. This release supplies Linux x86_64 GNU
binaries referencing GLIBC interfaces through 2.39; other architectures are not
published or verified by this beta. Building for an architecture is separate
from proving runtime/sandbox support on it.

## Reviewed installer

Download `install.sh` and `checksums.txt` from the
[versioned release](https://github.com/Aloosh101/Samad-Package-Manager/releases/tag/v0.4.0-beta.1),
review the script, then verify its digest against the release manifest:

```bash
sha256sum install.sh
# Compare with the install.sh entry in the release's checksums.txt.
sudo bash install.sh --version v0.4.0-beta.1
```

The installer downloads the five binaries over HTTPS, requires an exact checksum
entry for each, and verifies the CLI core version and worker protocols. Checksums
protect against corrupt or mismatched downloads; a manifest hosted alongside the
assets is not an independent publisher signature.

It installs root-owned executables in `/usr/local/bin`, keeps a backup under
`/var/backups/spm`, preserves an existing administrator service unit, and starts
`spmd.service` when systemd is running. Startup must use the installed daemon and
respond to `spm ps`. Failure after replacement attempts restoration of the prior
bundle and service state and reports incomplete installation. Backups remain for
manual recovery. It does not claim to roll back package/database migrations or
external administrator service side effects.

It does not add repositories, initialize applications, install applications,
enable boot startup, edit shell profiles or create `/usr/bin/spm` links.
To enable startup explicitly after successful installation:

```bash
sudo systemctl enable spmd.service
```

`--no-start` installs files without starting the daemon; on an existing active
installation it stops the managed service before replacing binaries and leaves
it stopped. A manually launched daemon must be stopped before replacement.
`--user` is explicitly unsupported by this system-bundle installer. Installing
SPM and choosing the scope of an application installation are different operations.
The new personal-scope application planner itself remains incomplete.

For offline use, place `checksums.txt` and all five architecture-suffixed binaries
in a trusted directory and run:

```bash
sudo bash install.sh --from-dir /absolute/path/to/release-assets --no-start
```

`--destdir /absolute/staging/root --from-dir /absolute/assets` stages files only,
without executing downloaded binaries, touching host services or relabeling host
files. It is a packaging/test mode, not a live rootless installation.

## SELinux

When SELinux is active, the installer requires `getenforce`, `restorecon` and
`matchpathcon`. It applies the installed system policy's expected contexts to the
installed executables and service unit, verifies the labels, and checks the socket
when starting the service. Labels inherited from a download/temp directory are
not treated as suitable installation labels. Enforcing remains Enforcing and
Permissive remains Permissive.

The installer never runs `setenforce`, writes SELinux configuration, changes
booleans, generates `audit2allow` rules, installs a policy module or relabels the
whole filesystem. Existing policy customizations remain authoritative. If expected
labels cannot be established or startup is denied, installation fails rather than
silently weakening host protection.

Correct file labels do not prove that every SELinux policy permits every SPM
operation. Strict/custom policies may require separately reviewed integration.
For a failure, inspect only the relevant service/audit records:

```bash
sudo systemctl status spmd.service
sudo journalctl -u spmd.service -b
sudo ausearch -m AVC,USER_AVC -ts recent
```

`ausearch` requires the system audit utilities. Diagnose the denied path, domain
and operation before changing policy. Do not disable enforcement to pass a test.
See [Red Hat's SELinux guidance](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/system_design_guide/using_selinux)
on restoring expected contexts and investigating denials.

Staging and mocked-policy tests check installer behavior; this release has not
been tested on a separate SELinux Enforcing machine. No claim of universal
SELinux distribution compatibility is made.

## AppArmor

The installer detects an enabled AppArmor kernel module and preserves existing
profiles and systemd `AppArmorProfile` settings. It does not load a generated
profile, disable a profile, switch one to complain mode or add broad permissions.
After startup, where the kernel exposes it, the daemon's AppArmor context is
reported. Service and socket checks must still pass under the actual policy.

A policy denying daemon startup triggers the same installation failure and
recovery path. Use `journalctl -u spmd.service` and relevant kernel `apparmor="DENIED"`
records to diagnose it. File contexts managed by SELinux and path/domain rules
managed by AppArmor are different mechanisms; `restorecon` does not repair an
AppArmor denial. Installing SPM does not authorize an application's host AppArmor
integration or Chromium user-namespace policy changes.

No dedicated SPM AppArmor confinement profile is claimed or silently installed.
An existing distribution/custom profile may require separately reviewed changes.
The installer tests exercise staging and policy adapters, not every active
AppArmor profile or SELinux/AppArmor combination.

## Build from source

```bash
git clone --branch v0.4.0-beta.1 https://github.com/Aloosh101/Samad-Package-Manager spm
cd spm
cargo build --locked --release --bins
```

Rust 1.92+ and native build dependencies are required. The source release also
contains vendored dependencies for offline Cargo builds. For manual installation,
install all five binaries together and restore/verify contexts on SELinux systems;
prefer the installer for the checked service/backup path. Do not copy a mixture
of worker versions into a live installation.

## After installation

`spm --help` and completions work locally. Package-management commands require the
daemon. Initialization is explicit:

```bash
sudo spm init
sudo spm repo list
sudo spm repo doctor --offline
```

Configure and trust the intended repository channels before fetching packages.
Read [the illustrated flow](package-installation-flow.md) and
[usage](usage.md), including `--no-refresh`, consent and support limits.

`spm self-update` uses the stable GitHub release channel by default. A prerelease is not
implicitly the stable `latest` release; use this beta's versioned installer to
select it with the installer's SELinux/AppArmor and startup checks. The daemon's
self-update transaction does not provide all those installer checks. The beta does not change another installed version unless you run an
installation/update command.
