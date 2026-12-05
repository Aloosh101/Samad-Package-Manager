# Installation

**Your System. Your Packages. Your Freedom.**

The current checkout is local version **0.4.0**, intentionally renamed after the
earlier local 0.4.5 build. This local installation does not publish GitHub assets;
remote `latest` and self-update may refer to a different build. Use all five
matching binaries from this checkout. See the [local release record](local-release-0.4.0.md).

The repository's GPL publication retires the previous binary releases. Until a
new binary release is published, use [Build from Source](#build-from-source).
The binary-download and self-update instructions below apply when release assets
are available.

## Quick Install (via script)

```bash
curl -fsSL https://github.com/Aloosh101/Samad-Package-Manager/releases/latest/download/install.sh | sudo bash
```

This auto-detects your architecture and OS, downloads the correct binary for `spm` (CLI), `spmd` (daemon), `spm-sandbox-worker`, `spm-runtime-worker`, and `spm-script-worker`, and installs them to `/usr/local/bin/`.

### Options

```bash
# System-wide install to /usr/local/bin (default)
curl -fsSL https://github.com/Aloosh101/Samad-Package-Manager/releases/latest/download/install.sh | sudo bash

# User install (~/.local/bin)
curl -fsSL https://github.com/Aloosh101/Samad-Package-Manager/releases/latest/download/install.sh | bash -s -- --user
```

## Manual Install

Download the binaries for your architecture from the [releases page](https://github.com/Aloosh101/Samad-Package-Manager/releases):

```bash
# Example: x86_64 Linux; install a complete matching bundle
for binary in spm spmd spm-sandbox-worker spm-runtime-worker spm-script-worker; do
  wget "https://github.com/Aloosh101/Samad-Package-Manager/releases/latest/download/${binary}-x86_64-linux-gnu"
  sudo install -m 755 "${binary}-x86_64-linux-gnu" "/usr/local/bin/${binary}"
done
```

## Self-Update

If you already have a working installation, update with:

```bash
# Fetch the published five-binary bundle (may differ from this local build)
spm self-update

# Restart the daemon to use the new version
sudo systemctl restart spmd
```

See [usage.md](usage.md#self-update) for details.

## Build from Source

```bash
git clone https://github.com/Aloosh101/Samad-Package-Manager spm
cd spm
cargo build --release
sudo cp target/release/spm /usr/local/bin/spm
sudo cp target/release/spmd /usr/local/bin/spmd
sudo install -m 755 target/release/spm-sandbox-worker /usr/local/bin/spm-sandbox-worker
sudo install -m 755 target/release/spm-runtime-worker /usr/local/bin/spm-runtime-worker
sudo install -m 755 target/release/spm-script-worker /usr/local/bin/spm-script-worker
```

### Requirements

- Rust 1.92+ (required by the locked dependencies)
- Linux kernel 5.10+ (for sandbox features)
- systemd (optional, for daemon socket activation)

## Post-Install

```bash
# Initialize SPM
sudo spm init

# Start the daemon
sudo spmd &

# Or install as a systemd service and start it
sudo spm init --install-daemon
sudo systemctl enable --now spmd

# Verify daemon is running
spm ps

# Add a repository
spm repo add debian --source deb \
  --mirror https://deb.debian.org/debian

# Update metadata
spm update

# Install a package
spm install hello
```

## Supported Architectures

| Architecture | Asset suffix |
|---|---|
| x86_64 | `x86_64-linux-gnu` |
| aarch64 | `aarch64-linux-gnu` |
| armv7 | `armv7-linux-gnueabihf` |
| i686 | `i686-linux-gnu` |
| riscv64 | `riscv64-linux-gnu` |

Application sandboxing requires a root-owned `spm-sandbox-worker` alongside the CLI, with root-owned non-writable ancestors. Install the source-built helper there too. Strict/Full require supported Linux namespaces, seccomp and Landlock; Full additionally requires delegated cgroup v2 permissions. Initialization and completion generation do not require a running daemon. See [hardening status](hardening-status.md).


SPM 0.4.0 also ships `spm-script-worker` for explicitly authorized fresh-DEB
script compatibility on Linux x86_64. Install the complete five-binary bundle;
when upgrading an older four-binary release, rerun the installer rather than
relying on its old updater. `sudo spm init --install-daemon` installs the required
systemd delegation drop-in and restarts the service. Missing namespaces or
resource delegation fail before script execution. See [script compatibility](script-compatibility.md).
