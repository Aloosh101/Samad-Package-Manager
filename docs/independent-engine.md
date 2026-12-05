# Independent engine: supported behavior and verification

SPM 0.4.4 resolves and installs authenticated DEB, RPM and SAM artifacts without
invoking external package-manager or signature-verification executables. Repository servers remain
external data sources. This is independent package management, not a promise
that every distribution's applications and scripts run on every host.

## Artifact pipeline

Repository metadata supplies the exact package name, native version,
architecture, archive path, size, digest and repository identity. The solver
carries that candidate into the approved transaction. Fetching does not search
again by name. The archive's actual name/version/architecture must agree before
host deployment. Unsupported architectures fail or are excluded.

All install fetch paths use the same downloader, including per-user and sandbox
archive retrieval. Caches are addressed by digest algorithm and digest. SHA256
is used for DEB/RPM; signed SAM v1 indexes retain their existing BLAKE3 contract.
Verification happens under the destination lock before atomic publication.
Existing verified archives are reused. Partial HTTP transfers use validators;
changing mirrors restarts a partial rather than assuming equal ETags imply
identical representations across servers. Every candidate still undergoes full
size/digest verification.

## Sources and trust

| Source | Metadata trust | Archive trust |
| --- | --- | --- |
| Debian / Ubuntu | OpenPGP InRelease, then signed Release index digests; Valid-Until enforced when present | Size and SHA256 from authenticated Packages |
| RPM with signed metadata | Detached OpenPGP repomd signature, then primary SHA256 | Candidate digest plus embedded OpenPGP header signature and a verified payload digest |
| RPM with `metadata_auth = "https-metalink"` | SHA256 of repomd supplied by an explicitly configured HTTPS metalink endpoint | Candidate digest plus embedded package signature, independently checked |
| SAM v1 | Ed25519 signed native index | Signed manifest, compressed payload and scripts; signed index archive digest |

HTTPS metalink trust is transport-authenticated discovery, not an OpenPGP
metadata signature. A package signature alone does not authenticate dependency
metadata. No automatic downgrade from detached signatures occurs. Missing
metadata support or missing package keys produces an explicit failure.

Discovery accepts bounded HTTPS mirrorlist/metalink responses and HTTPS
redirects. Configured direct mirrors remain supported. Mirror failures and
measured request times influence order within the running process, with a
60-second failure penalty; this is observed latency, not a bandwidth benchmark.
Doctor samples up to three discovered mirrors per logical RPM source. A 404 is
reported as a missing resource, not a transport outage.

RPM cache generations retain their original discovery result, sealed by a local
Ed25519 attestation key outside the repository cache. Consequently offline
resolution does not fetch today's metalink or invalidate a cache solely because
upstream published a newer repomd. The private key is administrator-only;
ordinary readers use its public key. Source/configuration changes invalidate
the cached provenance and require refresh. Cached RPM discovery provenance expires after seven days; a timestamp more than
five minutes in the future is rejected. Authentication alone still does not
assert upstream freshness beyond that explicit local policy. Protect and back
up the attestation key alongside SPM state. Loss requires rebuilding cache
generations, not trusting unsigned replacement provenance.

## Key onboarding and rotation

Obtain public keys from the publisher's official HTTPS service and independently
compare the full fingerprint against its published security material. Then:

```sh
sudo spm repo trust-key ubuntu ./ubuntu-archive-keyring.gpg \
  --fingerprint F6ECB3762474EDA9D21B7022871920D1991BC93C
```

The import parses OpenPGP inside SPM, selects only the matching certificate,
strips secret material, installs its public certificate in the scoped key store and adds the fingerprint
to that repository's `key_fingerprints`. Incorrect fingerprints fail before
changing configuration. Importing a key never disables signature verification.
During rotation, import the new verified fingerprint first, refresh and verify
the channel, then explicitly remove retired fingerprints from configuration.
Legacy configurations without a scope retain the existing administrator key
set; scope them explicitly before treating them as isolated trust domains.
For native repositories, `key_fingerprints` contains the allowed 64-character
SHA256 Ed25519 public-key IDs; public keys use `<key-id>.pub` in trusted-keys.

Examples in `data/repos.d/` are disabled, explicit x86_64/release configurations.
They do not silently pick a release based on an unrelated host distribution.
Fedora/RPM Fusion examples use Fedora 44 and must be reviewed when changing
release or architecture. Keep existing configurations backed up before replacing
them. Public web-search results, including COPR, are discovery hints: configure
their release, source and verified keys before installing through normal repos.
Public Debian search dispatches through the daemon's configured authenticated
repositories; it no longer adds a guessed release or downloads separately.

Publisher references used to check example trust material:

- [Fedora security and package key fingerprints](https://fedoraproject.org/security/)
- [Ubuntu security verification and official keyring](https://documentation.ubuntu.com/security/software-integrity/image-verification/)
- [RPM Fusion free release source](https://github.com/rpmfusion/rpmfusion-free-release)
- [RPM Fusion nonfree release source](https://github.com/rpmfusion/rpmfusion-nonfree-release)

## Terminal output

```sh
spm --color auto update --watch
spm --color always repo doctor
spm --color never repo doctor --offline
NO_COLOR=1 spm repo doctor
```

Auto color requires a terminal and respects NO_COLOR and TERM=dumb. An explicit
always/never flag takes precedence. Success is green, warnings yellow, errors
red, and phases cyan. Words/symbols retain meaning without color. Redirected
auto output has no ANSI styles or transient line controls. Remote control
characters are filtered from progress and final daemon messages, while normal
newlines in final reports remain. Progress is flushed immediately. Ctrl+C
detaches update observation; watch/status/cancel and root force remain available.

## Compatibility and remaining limits

- Existing foreign-manager ownership and transaction recovery protections remain
  in force. Independence does not authorize changing another manager's database.
- Maintainer scripts compile to native actions. Unknown syntax, operations and
  triggers reject the complete batch before mutation; supported operations execute
  through the native recipe contract below, without a shell runtime.
- DEB/RPM/SAM payload expansion is bounded to 512 MiB per stream; control/script
  metadata is bounded to 16 MiB where decoded. Tar extraction also limits declared
  size and entry count. Larger or unsupported packages fail rather than bypass
  the limits. This bounds expansion, not total process memory.
- Traversal and link-path checks apply to extraction, including SAM. RPM hardlinks
  remain unsupported. Legacy RPMs without a supported embedded signature and
  verified compressed-payload digest fail closed.
- Local DEBs normally require a trusted detached signature; local RPMs can use
  their embedded signature or a trusted detached signature. An exact unsigned
  DEB/RPM can be accepted with `--allow-unsigned-local` and typed hash-bound
  confirmation; this is not authenticated operation or script authorization.
  Existing invalid signatures fail even with the flag. See [script exceptions](script-compatibility.md).
- The selected rpm-rs dependency uses format parsing without its optional crypto
  backend; SPM uses its existing Sequoia policy directly. This avoids downgrading
  Sequoia merely to adopt a second verification backend.
- Compression and bundled SQLite can include native code. Inspect release linkage
  separately; independence from package engines does not mean a freestanding OS
  binary. Service control uses systemd D-Bus; architecture and PCI inspection use kernel
  interfaces. ldconfig, DKMS, initramfs and bootloader tools remain optional host
  integrations. Source builds and explicit user workloads may execute commands.

## Reproducing the independence test

```sh
cargo test --locked
cargo test --locked --test independence -- --ignored --nocapture
cargo clippy --locked --all-targets --no-deps -- -D warnings
cargo build --locked --release --bins
```

The explicit integration test requires Linux bubblewrap with user namespaces.
Its host-side fixture setup creates signed local repositories and copies only
the test executable, shell, dynamic loader and required libraries into a fresh
root. Inside that root the test asserts the prohibited engines are absent,
refreshes/searches three formats, installs/runs them, reuses cache with the HTTP
server offline, rejects edited RPM provenance, upgrades and removes all three.
Keys/signatures and archives are generated with Rust libraries, not external
package builders or GPG. This proves the supported fixture lifecycle, not all
upstream packages or a new host-wide privileged sandbox implementation.

## Native boundary in 0.4.1

Search uses a lightweight authenticated package catalog rather than rebuilding
SONAME/Contents indexes for each RPM source. Cached catalogs retain repository,
version and architecture; cache hits revalidate trust roots and expiration, while
input/config/key changes invalidate the generation. The first search parses each
enabled source once. Subsequent searches still hash authenticated inputs.

Application wrappers are content-addressed ELF launchers with embedded installation
roots and exact argument forwarding. Install all five binaries: spm, spmd,
spm-sandbox-worker, spm-runtime-worker and spm-script-worker. Existing shell wrappers are recognized
for removal/upgrade; upgrading regenerates the native wrapper. Self-update requires
all five verified assets and publishes them through the filesystem journal.

Guardian uses `guard-attach`, documented in usage.md. Legacy spawning commands
fail. There is no automatic restart of an external manager, and no claim of
complete interception of arbitrary root writes.

## Native recipes in 0.4.2

Supported maintainer operations now execute: systemd reload/start/stop/restart/
enable/disable through D-Bus; locked native system-account creation; staged
atomic directory publication; linker-cache refresh using the permitted ldconfig
host tool. Script AST parsing uses conch-parser 0.1.1, with no shell runtime.
Entire scripts and inactive branches must compile before mutation. Unknown
operations are rejected, not skipped. The pinned parser currently emits an
upstream future-Rust macro compatibility notice; current checks pass.

Exact supported command forms are:

```sh
systemctl daemon-reload
systemctl start example.service # also stop/restart/enable/disable
groupadd --system example # optional --gid ID before the name
useradd --system --gid example --home-dir /var/lib/example --shell /usr/sbin/nologin example
install -d -m 0750 -o 0 -g 0 /var/lib/example
/sbin/ldconfig
```

Service targets must be shipped by this package as regular unit files. Recognized
absolute command names are bounded by the parser; those utility executables are
not launched. Only ldconfig remains an explicitly permitted host tool. No claim
of support for every utility flag/order or distribution helper is made.

Comments, no-ops, set -e/-eu and actual exit 0 are supported. Debian/SAM phase
conditions (`if [ "$1" = configure ]`, also !=) and case arms are interpreted
natively. Known systemd-directory and linker-executable guards are modeled.
Substitutions, arbitrary variables, functions, loops, pipelines, redirections and
error-suppression chains fail preflight. RPM numeric lifecycle conditions remain
unsupported; Debian phase guards in RPM scripts reject instead of being silently
misinterpreted. Empty RPM ldconfig-interpreter scriptlets map to the linker action.
Parser limits are 64 KiB text and 16 compiled control-nesting levels.

Upgrades retain old scripts and run old prerm(upgrade), new preinst(upgrade),
publish payload, old postrm(upgrade), then new postinst(configure). User/sandbox
installs reject host-global actions even in inactive branches. SAM account and
directory declarations use native APIs; unsupported fields and triggers reject.
Legacy tmpfile declarations are directories; unmodeled fields fail parsing.

Native account changes use locking, staged fsynced writes and metadata/xattr
preservation. An interrupted multi-file update retains an intent marker rather
than guessing which account files to restore. Directories are configured in a
private sibling and atomically published without replacement. Existing foreign
metadata is never silently overwritten.

Effects have durable intent/completion records in /var/lib/spm/native-actions.
Inspect with `sudo spm native-actions`; `--retry ID` explicitly retries remaining
script actions. This does not acknowledge separate filesystem/package repair.
Manifest-hook recovery requires inspection, then explicit `--acknowledge ID
--note 'specific reconciliation evidence'`; records are retained.

Guardian `--unit NAME.service` can verify the exact externally started systemd
invocation and release only approved SPM ownership automatically after success.
Plain PID attachment, failed/changed invocation or lost observation remain
recovery cases. Backups remain archived; SPM never starts the manager or its unit.

## Application environments

The new environment planner uses exact authenticated candidates and native archive parsing; it does not invoke distribution package-manager engines. See [application-environments.md](application-environments.md) for the English CLI, advisory evidence contract and experimental runtime limits.
