#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 astech team
# Install one verified, matching SPM bundle. No package/repository initialization.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
VERSION=v0.4.0-beta.1
DESTDIR=
FROM_DIR=
START=yes
WORK=
BACKUP=
MUTATING=no
WAS_ACTIVE=no
WAS_SOCKET=no
UNIT=/etc/systemd/system/spmd.service
NAMES=(spm spmd spm-sandbox-worker spm-runtime-worker spm-script-worker)
die() { printf 'SPM installer: %s\n' "$*" >&2; if [[ "$MUTATING" == yes ]]; then rollback; fi; exit 1; }
usage() {
  cat <<'HELP'
SPM — Your System. Your Packages. Your Freedom.
Usage: install.sh [--version TAG] [--from-dir ASSETS] [--no-start]
       install.sh --destdir ABSOLUTE_DIRECTORY --from-dir ASSETS
System installation requires root and systemd unless --no-start is selected.
--destdir stages files only: no host services, relabeling, or binary execution.
--from-dir uses a release asset directory containing checksums.txt and five binaries.
SELinux uses the existing system policy; no policy or enforcement changes are made.
HELP
}
while (($#)); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --version|--from-dir|--destdir)
      (($# >= 2)) || die "Missing value for $1"
      case "$1" in --version) VERSION=$2 ;; --from-dir) FROM_DIR=$2 ;; --destdir) DESTDIR=$2; START=no ;; esac
      shift 2 ;;
    --version=*) VERSION=${1#*=}; shift ;;
    --no-start) START=no; shift ;;
    --user) die "This installer installs a matching system daemon/worker bundle; --user is unsupported. Application scope is a separate choice." ;;
    *) die "Unknown option: $1" ;;
  esac
done
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]] || die "Use an explicit release tag, for example v0.4.0-beta.1"
[[ $(uname -s) == Linux ]] || die "Linux is required"
case $(uname -m) in
 x86_64|amd64) ARCH=x86_64-linux-gnu ;;
 aarch64|arm64) ARCH=aarch64-linux-gnu ;;
 armv7l|armv7) ARCH=armv7-linux-gnueabihf ;;
 i686|i386) ARCH=i686-linux-gnu ;;
 riscv64) ARCH=riscv64-linux-gnu ;;
 *) die "Unsupported architecture" ;;
esac
for tool in sha256sum mktemp install stat mv cp awk; do command -v "$tool" >/dev/null || die "Required tool missing: $tool"; done
# Reject symlink ancestry and mutable directories for privileged destinations.
trusted_directory() {
  local path=$1 part current= mode owner
  [[ "$path" == /* && "$path" != *'/../'* && "$path" != */.. ]] || die "Unsafe directory: $path"
  IFS=/ read -r -a components <<< "$path"
  for part in "${components[@]}"; do
    [[ -n "$part" ]] || continue
    [[ "$part" != . && "$part" != .. ]] || die "Unsafe directory component"
    current+=/$part
    [[ ! -L "$current" ]] || die "Refusing symlink directory: $current"
    [[ -d "$current" ]] || mkdir -m 0755 "$current"
    if [[ -z "$DESTDIR" ]]; then
      owner=$(stat -c %u "$current"); mode=$(stat -c %a "$current")
      [[ "$owner" == 0 ]] && (( (8#$mode & 0022) == 0 )) || die "Untrusted root destination: $current"
    fi
  done
}
APPARMOR=Disabled
if [[ -z "$DESTDIR" && -r /sys/module/apparmor/parameters/enabled ]]; then
  read -r apparmor_enabled < /sys/module/apparmor/parameters/enabled || die "Cannot read AppArmor state"
  case "$apparmor_enabled" in Y|Y[[:space:]]*) APPARMOR=Enabled ;; N|N[[:space:]]*) ;; *) die "Unknown AppArmor state" ;; esac
fi
SELINUX=Disabled
if [[ -z "$DESTDIR" ]]; then
  [[ $(id -u) == 0 ]] || die "Run system installation as root"
  [[ "$START" == no || -d /run/systemd/system ]] || die "No running systemd; use --no-start for a manual daemon installation"
  if [[ -e /sys/fs/selinux/enforce ]]; then
    command -v getenforce >/dev/null || die "SELinux is active but getenforce is missing"
    SELINUX=$(getenforce)
    [[ "$SELINUX" == Enforcing || "$SELINUX" == Permissive ]] || die "Cannot establish SELinux enforcement state"
    command -v restorecon >/dev/null || die "SELinux requires restorecon; install the system policy utilities first"
    command -v matchpathcon >/dev/null || die "SELinux requires matchpathcon; install the system policy utilities first"
  elif command -v getenforce >/dev/null; then
    SELINUX=$(getenforce) || die "Cannot read SELinux state"
    [[ "$SELINUX" == Disabled ]] || die "SELinux is active but selinuxfs is unavailable; refuse ambiguous labeling"
  fi
  command -v flock >/dev/null || die "flock is required for safe installer serialization"
  trusted_directory /run
  [[ ! -L /run/spm-installer.lock ]] || die "Refusing symlink installer lock"
  exec 9>/run/spm-installer.lock
  flock -n 9 || die "Another SPM installation is in progress"
  trusted_directory /usr/local/bin
  trusted_directory /etc/systemd/system
  trusted_directory /var/backups/spm
else
  [[ $(id -u) != 0 ]] || die "Run staging as an ordinary user; do not stage into user-controlled paths as root"
  [[ "$DESTDIR" == /* && "$DESTDIR" != / ]] || die "--destdir requires an absolute staging directory other than /"
  [[ -n "$FROM_DIR" ]] || die "Staging requires --from-dir"
  trusted_directory "$DESTDIR/usr/local/bin"
  trusted_directory "$DESTDIR/etc/systemd/system"
fi
WORK=$(mktemp -d "/tmp/spm-install.XXXXXXXX")
cleanup() { [[ -z "$WORK" ]] || rm -rf -- "$WORK"; }
relabel() {
  [[ "$SELINUX" == Disabled ]] && return 0
  restorecon -- "$1" || return 1
  matchpathcon -V -- "$1" || return 1
}
rollback() {
  local status=$? name target
  trap - ERR INT TERM
  if [[ "$MUTATING" == yes && -n "$BACKUP" ]]; then
    printf 'SPM installation failed; restoring prior binaries/unit from %s\n' "$BACKUP" >&2
    if [[ -z "$DESTDIR" && -d /run/systemd/system ]]; then systemctl stop spmd.service || true; fi
    for name in "${NAMES[@]}"; do
      target="$DESTDIR/usr/local/bin/$name"
      if [[ -e "$BACKUP/$name" ]]; then
        cp -p -- "$BACKUP/$name" "$target.spm-restore" && mv -fT -- "$target.spm-restore" "$target" && relabel "$target" || printf 'Manual recovery required: %s\n' "$target" >&2
      else rm -f -- "$target"; fi
    done
    if [[ -e "$BACKUP/spmd.service" ]]; then
      cp -p -- "$BACKUP/spmd.service" "$DESTDIR$UNIT" && relabel "$DESTDIR$UNIT" || true
    elif [[ -e "$BACKUP/new-unit" ]]; then rm -f -- "$DESTDIR$UNIT"; fi
    if [[ -z "$DESTDIR" && -d /run/systemd/system ]]; then
      systemctl daemon-reload || true
      [[ "$WAS_ACTIVE" == no ]] || systemctl start spmd.service || true
      [[ "$WAS_SOCKET" == no ]] || systemctl start spmd.socket || true
    fi
  fi
  printf 'Installation did not complete. SELinux: %s; AppArmor: %s. Host security policy was not changed. Inspect journalctl -u spmd.service and relevant AVC/AppArmor DENIED records.\n' "$SELINUX" "$APPARMOR" >&2
  exit "$((status == 0 ? 1 : status))"
}
trap cleanup EXIT
trap rollback ERR INT TERM
fetch() {
  local name=$1 limit=268435456
  [[ "$name" != checksums.txt ]] || limit=1048576
  if [[ -n "$FROM_DIR" ]]; then
    [[ -f "$FROM_DIR/$name" && ! -L "$FROM_DIR/$name" ]] || die "Missing regular release asset: $name"
    (( $(stat -c %s "$FROM_DIR/$name") <= limit )) || die "Release asset exceeds size limit: $name"
    cp -- "$FROM_DIR/$name" "$WORK/$name"
  else
    command -v curl >/dev/null || die "curl is required for downloads"
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --location --retry 2 --max-filesize "$limit" --output "$WORK/$name" \
      "https://github.com/Aloosh101/Samad-Package-Manager/releases/download/$VERSION/$name"
  fi
}
fetch checksums.txt
for name in "${NAMES[@]}"; do
  asset="$name-$ARCH"
  fetch "$asset"
  expected=$(awk -v name="$asset" '$2 == name {print $1}' "$WORK/checksums.txt")
  [[ "$expected" =~ ^[a-f0-9]{64}$ ]] || die "Missing, duplicate or malformed checksum: $asset"
  actual=$(sha256sum "$WORK/$asset"); actual=${actual%% *}
  [[ "$actual" == "$expected" ]] || die "Checksum mismatch: $asset"
  chmod 0755 "$WORK/$asset"
done
if [[ -z "$DESTDIR" ]]; then
  core=${VERSION#v}; core=${core%%-*}
  [[ $("$WORK/spm-$ARCH" --version) == "spm $core" ]] || die "Release core version mismatch"
  [[ $("$WORK/spm-sandbox-worker-$ARCH" --protocol-version) == 'spm-sandbox-worker environment-v2' ]] || die "Incompatible sandbox protocol"
  [[ $("$WORK/spm-script-worker-$ARCH" --protocol-version) == 'spm-script-worker private-debian-v1' ]] || die "Incompatible script protocol"
  BACKUP=$(mktemp -d /var/backups/spm/install-XXXXXXXX)
else BACKUP="$WORK/backup"; mkdir "$BACKUP"; fi
for name in "${NAMES[@]}"; do
  target="$DESTDIR/usr/local/bin/$name"
  [[ ! -e "$target.spm-new" && ! -L "$target.spm-new" && ! -e "$target.spm-restore" && ! -L "$target.spm-restore" ]] || die "Unresolved staged installer file: $target"
  [[ ! -L "$target" && ( ! -e "$target" || -f "$target" ) ]] || die "Refusing non-regular executable destination: $target"
  if [[ -e "$target" ]]; then
    if [[ -z "$DESTDIR" ]]; then
      owner=$(stat -c %u "$target"); mode=$(stat -c %a "$target")
      [[ "$owner" == 0 ]] && (( (8#$mode & 0022) == 0 )) || die "Existing binary is not trusted root-owned data: $target"
    fi
    cp -p -- "$target" "$BACKUP/$name"
  fi
done
[[ ! -L "$DESTDIR$UNIT" ]] || die "Refusing symlink unit file"
# Preserve administrator units. Do not silently overwrite their hardening choices.
if [[ -e "$DESTDIR$UNIT" ]]; then cp -p -- "$DESTDIR$UNIT" "$BACKUP/spmd.service"; else touch "$BACKUP/new-unit"; fi
if [[ -z "$DESTDIR" && -d /run/systemd/system ]]; then
  if systemctl is-active --quiet spmd.service; then WAS_ACTIVE=yes; fi
  if systemctl is-active --quiet spmd.socket; then WAS_SOCKET=yes; fi
  if [[ -S /run/spm.sock && "$WAS_ACTIVE" == no ]]; then die "A daemon outside spmd.service owns the socket; stop it before updating the bundle"; fi
  MUTATING=yes
  if [[ "$WAS_SOCKET" == yes ]]; then systemctl stop spmd.socket; fi
  if [[ "$WAS_ACTIVE" == yes ]]; then systemctl stop spmd.service; fi
fi
MUTATING=yes
for name in "${NAMES[@]}"; do
  target="$DESTDIR/usr/local/bin/$name"
  install -m 0755 -- "$WORK/$name-$ARCH" "$target.spm-new"
  mv -fT -- "$target.spm-new" "$target"
  relabel "$target"
done
if [[ -e "$BACKUP/new-unit" ]]; then
  cat > "$DESTDIR$UNIT" <<'SERVICE'
[Unit]
Description=SPM package-management daemon
After=network.target local-fs.target
[Service]
Type=simple
ExecStart=/usr/local/bin/spmd
Restart=on-failure
RestartSec=5
ProtectSystem=false
Delegate=cpu memory pids
DelegateSubgroup=daemon
[Install]
WantedBy=multi-user.target
SERVICE
  chmod 0644 "$DESTDIR$UNIT"
fi
relabel "$DESTDIR$UNIT"
if [[ -z "$DESTDIR" && -d /run/systemd/system ]]; then
  systemctl daemon-reload
  if [[ "$WAS_SOCKET" == yes && "$START" == yes ]]; then systemctl start spmd.socket; fi
  if [[ "$START" == yes ]]; then
    systemctl start spmd.service
    systemctl is-active --quiet spmd.service
    daemon_pid=$(systemctl show --property MainPID --value spmd.service)
    [[ "$daemon_pid" =~ ^[1-9][0-9]*$ && /proc/$daemon_pid/exe -ef /usr/local/bin/spmd ]] || die "The active service does not run the installed spmd"
    for ((attempt=0; attempt<50; attempt++)); do [[ ! -S /run/spm.sock ]] || break; sleep 0.1; done
    [[ -S /run/spm.sock ]] || false
    relabel /run/spm.sock
    /usr/local/bin/spm ps
    if [[ "$APPARMOR" == Enabled && -r /proc/$daemon_pid/attr/apparmor/current ]]; then
      IFS= read -r apparmor_profile < "/proc/$daemon_pid/attr/apparmor/current" || die "Cannot inspect active AppArmor profile"
      printf 'Daemon AppArmor context: %s\n' "$apparmor_profile"
    fi
  fi
fi
MUTATING=no
printf 'SPM %s bundle installed. SELinux: %s; AppArmor: %s.\n' "$VERSION" "$SELINUX" "$APPARMOR"
if [[ -n "$DESTDIR" ]]; then printf 'Staged only under %s; nothing activated.\n' "$DESTDIR"; else printf 'Backup: %s\nEnable boot startup explicitly with: systemctl enable spmd.service\n' "$BACKUP"; fi
