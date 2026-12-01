#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
# Install or update only the SovaGrid stack on a supported Linux host.
# SOVAGRID_JOURNAL_INSTALL_V1
# SOVAGRID_CONTAINER_INVENTORY_V1
# SOVAGRID_PUBLIC_WEB_V1
# SOVAGRID_LOCAL_WEB_V1
# SOVAGRID_RELEASE_FEED_UNITS_V1
# SOVAGRID_HUB_BACKUP_BROKER_V1
# SOVAGRID_EXTERNAL_AGENT_APPLY_UNIT_V1
# SOVAGRID_SSH_GATEWAY_INSTALL_V1
# SOVAGRID_WEB_AGENT_INSTALL_V1
# SOVAGRID_WEB_RESTORE_V1
# SOVAGRID_WEB_ASSET_LAYOUT_V1
# SOVAGRID_INDEPENDENT_TERMINAL_V1
set -euo pipefail
umask 077
# Keep the verified source tree free of generated Python bytecode on fresh installs.
export PYTHONDONTWRITEBYTECODE=1

die() { printf 'SovaGrid: %s\n' "$*" >&2; exit 1; }
say() { printf 'SovaGrid: %s\n' "$*"; }

installation_lock() {
  # This lock is outside every replaceable SovaGrid tree. Fail immediately:
  # older updaters may already hold the later candidate/public locks.
  local lock=/run/sovagrid-installation.lock inherited=${SOVAGRID_INSTALLATION_LOCK_FD:-}
  command -v flock >/dev/null 2>&1 && command -v stat >/dev/null 2>&1 ||
    die 'installation requires flock and stat from Linux core utilities'
  [[ ! -L $lock ]] || die 'installation lock is unsafe'
  if [[ ! -e $lock ]]; then
    ( set -o noclobber; : > "$lock" ) 2>/dev/null ||
      [[ -f $lock && ! -L $lock ]] || die 'cannot create installation lock'
  fi
  [[ -f $lock && $(stat -c '%u:%g:%a:%h' "$lock") == 0:0:600:1 ]] ||
    die 'installation lock is unsafe'
  if [[ -n $inherited ]]; then
    [[ $inherited =~ ^[0-9]+$ && $inherited -ge 3 && $inherited -le 1048576 ]] ||
      die 'invalid inherited installation lock'
    [[ $(stat -Lc '%d:%i:%u:%g:%a:%h' "/proc/self/fd/$inherited") == \
       "$(stat -c '%d:%i:%u:%g:%a:%h' "$lock")" ]] ||
      die 'inherited installation lock does not match the host lock'
    exec 7>&"$inherited"
  else
    exec 7>>"$lock"
    [[ $(stat -Lc '%d:%i' /proc/self/fd/7) == "$(stat -c '%d:%i' "$lock")" ]] ||
      die 'installation lock changed while opening'
  fi
  flock -n 7 || die 'another SovaGrid installation, update or restore is running'
  [[ ! -e /var/lib/.sovagrid-host-restore-in-progress &&
     ! -L /var/lib/.sovagrid-host-restore-in-progress ]] ||
    die 'an interrupted host restore must be recovered before installing or updating SovaGrid'
  [[ ! -e /var/lib/.sovagrid-uninstall-recovery.json &&
     ! -L /var/lib/.sovagrid-uninstall-recovery.json ]] ||
    die 'finish interrupted SovaGrid removal with run.sh --uninstall'
}

[[ ${EUID} -eq 0 ]] || die 'run as root (sudo ./run.sh)'
if [[ ${1:-} == --uninstall ]]; then
  shift
  script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  exec /usr/bin/python3 -B -I "$script_dir/deploy/uninstall.py" "$@"
fi
SOVAGRID_MIN_SYSTEMD='247'
SOVAGRID_MIN_PYTHON='3.10'

python_version_supported() {
  "$1" -B -I -c 'import sys; minimum=tuple(map(int, sys.argv[1].split("."))); sys.exit(sys.version_info[:2] < minimum)' \
    "$SOVAGRID_MIN_PYTHON"
}

require_host_capabilities() {
  local tool state version major record
  local -a missing=()
  (( BASH_VERSINFO[0] >= 4 )) || die 'Bash 4 or newer is required'
  for tool in basename bash cat chmod chown cmp cut dirname env find flock getent grep groupadd id \
              install ln mkdir mktemp mv rm runuser sha256sum sleep stat systemctl systemd-analyze touch tr uname useradd; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  (( ${#missing[@]} == 0 )) || die "missing required host tools: ${missing[*]}; prepare these tools before installing"
  [[ $(uname -s) == Linux ]] || die 'a Linux kernel is required'
  [[ -d /run/systemd/system ]] || die 'an active systemd manager is required'
  state=$(systemctl is-system-running 2>/dev/null) || true
  [[ $state == running || $state == degraded ]] || die 'an active systemd manager is required (running or degraded)'
  version=$(systemctl show --property=Version --value 2>/dev/null) || die 'cannot query the active systemd manager version'
  [[ $version =~ ^([1-9][0-9]*) ]] || die 'cannot parse the active systemd manager version'
  major=${BASH_REMATCH[1]}
  (( ${#major} <= 4 && 10#$major >= SOVAGRID_MIN_SYSTEMD )) || die "systemd $SOVAGRID_MIN_SYSTEMD or newer is required"
  [[ -d /proc/self/fd && -r /proc/stat && -r /proc/meminfo && -r /proc/net/dev ]] ||
    die 'Linux procfs with process descriptors, CPU, memory and network counters is required'
  record=$(getent passwd root) || die 'the root user must resolve through getent'
  [[ $record == root:*:0:0:* ]] || die 'the root user must have UID and primary GID 0'
  record=$(getent group root) || die 'the root group must resolve through getent'
  [[ $record == root:*:0:* ]] || die 'the root group must have GID 0'
  [[ -x /usr/sbin/nologin ]] || die 'service identities require /usr/sbin/nologin'
  [[ $(stat -c '%u:%g' /) == 0:0 ]] || die 'Linux stat -c and a root-owned filesystem root are required'
  if command -v python3 >/dev/null 2>&1; then
    python_version_supported python3 || die "Python $SOVAGRID_MIN_PYTHON or newer is required"
  fi
  if [[ -x /usr/bin/python3 ]]; then
    python_version_supported /usr/bin/python3 || die "/usr/bin/python3 must be Python $SOVAGRID_MIN_PYTHON or newer"
  fi
}
require_host_capabilities

require_local_docker_target() {
  local context=${DOCKER_CONTEXT:-} endpoint=${DOCKER_HOST:-} context_checked=0
  [[ -z $endpoint || $endpoint == unix:///var/run/docker.sock ]] ||
    die 'managed installation requires the local Docker socket; an explicit nonlocal DOCKER_HOST was refused'
  if [[ -n $context ]]; then
    command -v docker >/dev/null 2>&1 || die 'the selected Docker context cannot be inspected without a Docker CLI'
    endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null) ||
      die 'cannot inspect the selected Docker context endpoint'
    context_checked=1
  elif [[ -z $endpoint ]] && command -v docker >/dev/null 2>&1; then
    # Docker 20.10 can inspect the current context directly; `context show`
    # was added later. Inspection reads local metadata without selecting it.
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null) ||
      die 'cannot inspect the selected Docker context endpoint'
    context_checked=1
  fi
  [[ $context_checked == 0 || $endpoint == unix:///var/run/docker.sock ]] ||
    die 'managed installation requires a Docker context for the local Unix socket'
  unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
  export DOCKER_HOST=unix:///var/run/docker.sock
}

apt_refreshed=0
apt_refresh() {
  command -v apt-get >/dev/null 2>&1 || die 'automatic package installation is unavailable; prepare the missing dependencies manually'
  if (( ! apt_refreshed )); then
    DEBIAN_FRONTEND=noninteractive apt-get update
    apt_refreshed=1
  fi
}

install_packages() {
  local capabilities=$1
  shift
  command -v apt-get >/dev/null 2>&1 ||
    die "missing dependencies: $capabilities; no automatic package adapter is available, install them manually and rerun"
  apt_refresh
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove "$@"
}

restore_docker_with_binary() {
  local binary=$1
  shift
  env -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH \
    "$binary" --host unix:///var/run/docker.sock "$@"
}

restore_local_docker() {
  restore_docker_with_binary /usr/bin/docker "$@"
}

restore_retained_docker_empty() {
  local root=${1%/} required_owner=${2:-0} candidate entry mode
  for candidate in "$root"/var/lib/docker "$root"/var/lib/containerd "$root"/etc/docker \
                   "$root"/etc/systemd/system/docker.service.d; do
    if [[ -e $candidate || -L $candidate ]]; then
      [[ -d $candidate && ! -L $candidate ]] || die 'retained Docker state is unsafe to inspect'
      [[ $(stat -c '%u' "$candidate") == "$required_owner" ]] || die 'retained Docker state has an unsafe owner'
      mode=$(stat -c '%a' "$candidate") || die 'cannot inspect retained Docker permissions'
      [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 022) == 0 )) ||
        die 'retained Docker state has unsafe permissions'
      entry=$(find "$candidate" -mindepth 1 -maxdepth 1 -print -quit) ||
        die 'cannot inspect retained Docker state'
      [[ -z $entry ]] || die 'retained Docker state requires manual inspection before restore setup'
    fi
  done
  for candidate in "$root"/etc/default/docker "$root"/etc/systemd/system/docker.service \
                   "$root"/run/docker.sock; do
    [[ ! -e $candidate && ! -L $candidate ]] ||
      die 'retained Docker configuration requires manual inspection before restore setup'
  done
}

require_new_docker_target() {
  if command -v dockerd >/dev/null 2>&1 || systemctl is-active --quiet docker.service; then
    die 'an existing Docker engine requires manual inspection before dependency installation'
  fi
  restore_retained_docker_empty /
}

compose_plugin_supported() {
  local version major
  version=$("$@" compose version --short 2>/dev/null) || return 1
  [[ $version =~ ^v?([1-9][0-9]*)\.[0-9]+\.[0-9]+([+~-][[:alnum:].~_-]+)?$ ]] || return 1
  major=${BASH_REMATCH[1]}
  (( ${#major} <= 4 && 10#$major >= 2 ))
}

apt_compose_candidate_supported() {
  local policy field candidate rest major
  command -v apt-get >/dev/null 2>&1 && command -v apt-cache >/dev/null 2>&1 || return 1
  policy=$(LC_ALL=C apt-cache policy "$1") || return 1
  while read -r field candidate rest; do
    [[ $field == Candidate: ]] || continue
    candidate=${candidate#*:}
    [[ $candidate =~ ^([1-9][0-9]*)\. ]] || return 1
    major=${BASH_REMATCH[1]}
    (( ${#major} <= 4 && 10#$major >= 2 ))
    return
  done <<< "$policy"
  return 1
}

apt_compose_preserves_docker() {
  # A Compose dependency must not install, replace, upgrade or restart an
  # existing Docker engine/CLI/runtime. Use the independent plugin instead.
  local plan action package rest
  command -v apt-get >/dev/null 2>&1 || return 1
  plan=$(LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get --simulate install \
    --no-install-recommends --no-remove "$1") || return 1
  while read -r action package rest; do
    package=${package%%:*}
    case $action:$package in
      Remv:*|Inst:docker.io|Conf:docker.io|Inst:docker-ce|Conf:docker-ce|\
      Inst:docker-ce-cli|Conf:docker-ce-cli|Inst:docker-cli|Conf:docker-cli|Inst:docker-ce-rootless-extras|Conf:docker-ce-rootless-extras|\
      Inst:containerd|Conf:containerd|Inst:containerd.io|Conf:containerd.io|Inst:runc|Conf:runc|\
      Inst:moby-engine|Conf:moby-engine|Inst:moby-cli|Conf:moby-cli|\
      Inst:moby-containerd|Conf:moby-containerd|Inst:moby-runc|Conf:moby-runc) return 1 ;;
    esac
  done <<< "$plan"
}

install_compose_binary() (
  # Docker documents this system-wide plugin path. Pin the official stable
  # release and asset digests reviewed at:
  # https://api.github.com/repos/docker/compose/releases/tags/v5.6.1
  # https://docs.docker.com/compose/install/linux/#install-the-plugin-manually
  local version=v5.6.1 architecture digest directory mode
  local destination=/usr/local/lib/docker/cli-plugins/docker-compose
  case $(uname -m) in
    x86_64|amd64) architecture=x86_64; digest=47737f4236e6d3ccea7291995203f8f018058783b4c3a9469119811a0b5db8c0 ;;
    aarch64|arm64) architecture=aarch64; digest=42cfa75f51ad0ccf290bad37899e0038a8c10a0069e85233ecc1d53e3ff1347d ;;
    *) die 'automatic Compose download supports amd64 and arm64 only' ;;
  esac
  if ! command -v curl >/dev/null 2>&1; then
    install_packages 'curl with HTTPS support and trusted CA certificates' curl ca-certificates
  fi
  command -v sha256sum >/dev/null 2>&1 || die 'Compose verification requires sha256sum'
  for directory in /usr /usr/local /usr/local/lib /usr/local/lib/docker /usr/local/lib/docker/cli-plugins; do
    if [[ ! -e $directory && ! -L $directory ]]; then
      install -d -o root -g root -m 0755 "$directory"
    fi
    [[ -d $directory && ! -L $directory && $(stat -c '%u:%g' "$directory") == 0:0 ]] ||
      die 'system-wide Docker plugin directory is unsafe'
    mode=$(stat -c '%a' "$directory")
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 022) == 0 )) ||
      die 'system-wide Docker plugin directory permissions are unsafe'
  done
  [[ ! -e $destination && ! -L $destination ]] ||
    die 'existing system-wide Compose plugin requires manual inspection'
  # This variable belongs to the subshell, so it remains available to its
  # EXIT trap after Bash has unwound function-local variables.
  compose_download_stage=$(mktemp -d /usr/local/lib/docker/cli-plugins/.sovagrid-compose.XXXXXXXX) ||
    die 'cannot create a private Compose download directory'
  trap 'rm -rf -- "$compose_download_stage"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 240 --max-filesize 67108864 \
    --output "$compose_download_stage/docker-compose" \
    "https://github.com/docker/compose/releases/download/$version/docker-compose-linux-$architecture" ||
    die 'cannot download the pinned official Compose plugin over HTTPS; curl and trusted CA certificates are required'
  [[ -s $compose_download_stage/docker-compose && ! -L $compose_download_stage/docker-compose && \
     $(stat -c '%s' "$compose_download_stage/docker-compose") -le 67108864 ]] || die 'Compose download is empty or too large'
  printf '%s  %s\n' "$digest" "$compose_download_stage/docker-compose" | sha256sum --check --status ||
    die 'the downloaded Compose plugin SHA-256 does not match the reviewed release'
  chmod 0755 "$compose_download_stage/docker-compose"
  [[ $("$compose_download_stage/docker-compose" version --short) == "${version#v}" ]] ||
    die 'the verified Compose plugin cannot run on this host'
  [[ ! -e $destination && ! -L $destination ]] || die 'system-wide Compose plugin appeared during download'
  # No-clobber publication preserves a plugin installed by another administrator.
  ln -- "$compose_download_stage/docker-compose" "$destination" || die 'cannot safely install the verified Compose plugin'
)

install_core_dependencies() {
  local restore_mode=${1:-0} docker_available=0 package policy field candidate rest
  local -a missing=()
  local -a docker_packages=(docker.io)
  local -a docker_command=(restore_local_docker)
  if [[ -x /usr/bin/docker ]]; then
    docker_available=1
  elif command -v docker >/dev/null 2>&1; then
    die 'missing dependency: /usr/bin/docker; prepare the existing Docker installation manually before continuing'
  fi
  if (( docker_available )); then
    "${docker_command[@]}" info >/dev/null || die 'Docker daemon is unavailable; existing containers were not changed'
    [[ $("${docker_command[@]}" info --format '{{.OSType}}') == linux ]] ||
      die 'Docker Engine must support Linux containers on this managed host'
  fi
  if ! command -v python3 >/dev/null 2>&1 || [[ ! -x /usr/bin/python3 ]]; then missing+=("Python $SOVAGRID_MIN_PYTHON+ at /usr/bin/python3"); fi
  (( docker_available )) || missing+=('Docker CLI at /usr/bin/docker and running Engine')
  command -v ip >/dev/null 2>&1 || missing+=('ip')
  command -v ss >/dev/null 2>&1 || missing+=('ss')
  if (( ${#missing[@]} )) && ! command -v apt-get >/dev/null 2>&1; then
    die "missing dependencies: ${missing[*]}; no automatic package adapter is available, install them manually and rerun"
  fi
  if (( ! docker_available )); then require_new_docker_target; fi
  if ! command -v python3 >/dev/null 2>&1 || [[ ! -x /usr/bin/python3 ]]; then
    install_packages "Python $SOVAGRID_MIN_PYTHON+ at /usr/bin/python3" python3
  fi
  python_version_supported python3 && python_version_supported /usr/bin/python3 ||
    die "Python $SOVAGRID_MIN_PYTHON or newer is required at /usr/bin/python3 and on PATH"
  if ! command -v ip >/dev/null 2>&1 || ! command -v ss >/dev/null 2>&1; then
    install_packages 'iproute2 commands: ip ss' iproute2
  fi
  command -v ip >/dev/null 2>&1 && command -v ss >/dev/null 2>&1 || die 'missing dependencies: ip ss (iproute2)'

  if (( ! docker_available )); then
    say 'installing Docker from Linux distribution packages'
    apt_refresh
    # Some repositories split the CLI from docker.io and only recommend it.
    # Select this by actual package metadata, independently of distro names.
    if command -v apt-cache >/dev/null 2>&1 && policy=$(LC_ALL=C apt-cache policy docker-cli); then
      while read -r field candidate rest; do
        [[ $field == Candidate: ]] || continue
        if [[ -n $candidate && $candidate != '(none)' ]]; then docker_packages+=(docker-cli); fi
        break
      done <<< "$policy"
    fi
    install_packages 'Docker CLI and Engine' "${docker_packages[@]}"
    [[ -x /usr/bin/docker ]] || die 'missing dependency after package installation: /usr/bin/docker; Docker was not enabled'
    systemctl enable --now docker
  fi
  "${docker_command[@]}" info >/dev/null || die 'Docker daemon is unavailable; existing containers were not changed'
  [[ $("${docker_command[@]}" info --format '{{.OSType}}') == linux ]] ||
    die 'Docker Engine must support Linux containers on this managed host'

  if ! compose_plugin_supported "${docker_command[@]}"; then
    say 'installing the Docker Compose plugin'
    if command -v apt-get >/dev/null 2>&1; then apt_refresh; fi
    # Debian 13 calls its V2 package docker-compose; Debian 12's package of
    # the same name is V1 and must never satisfy this prerequisite.
    for package in docker-compose-v2 docker-compose-plugin docker-compose; do
      if apt_compose_candidate_supported "$package" && apt_compose_preserves_docker "$package"; then
        install_packages 'Docker Compose V2 or newer plugin' "$package"
        compose_plugin_supported "${docker_command[@]}" && break
      fi
    done
    if ! compose_plugin_supported "${docker_command[@]}"; then install_compose_binary; fi
  fi
  compose_plugin_supported "${docker_command[@]}" || die 'Docker Compose V2 or newer is unavailable'
  # Version output alone does not prove that this plugin can negotiate with
  # the installed daemon. This only lists containers; it creates no resources.
  printf 'services:\n  probe:\n    image: scratch\n' | \
    "${docker_command[@]}" compose --project-name sovagrid-installer-preflight --file - ps --all --quiet >/dev/null ||
    die 'Docker Compose cannot communicate with the existing daemon; existing containers were not changed'
  "${docker_command[@]}" compose version
}

install_wireguard_dependencies() {
  (( ${with_wireguard:-0} )) || return 0
  local tool crypto_available=0
  local -a missing=()
  for tool in wg wg-quick ip; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if /usr/bin/python3 -B -I -c 'import cryptography' >/dev/null 2>&1; then crypto_available=1; fi
  (( crypto_available )) || missing+=('Python cryptography')
  if (( ${#missing[@]} )) && ! command -v apt-get >/dev/null 2>&1; then
    die "missing WireGuard dependencies: ${missing[*]}; no automatic package adapter is available, install them manually and rerun"
  fi
  if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
    install_packages 'WireGuard wg wg-quick and iproute2 ip' wireguard-tools iproute2
  fi
  if (( ! crypto_available )); then
    install_packages 'Python cryptography for sealed client-profile export' python3-cryptography
  fi
  command -v wg >/dev/null && command -v wg-quick >/dev/null && command -v ip >/dev/null &&
    /usr/bin/python3 -B -I -c 'import cryptography' >/dev/null || die 'WireGuard feature dependencies are incomplete'
}

restore_target_empty() {
  local root=${1%/} candidate inventory passwd_entries group_entries
  [[ -z $root || $root == /* ]] || die 'invalid restore target root'
  for candidate in "$root"/var/lib/sovagrid-host-backups "$root"/var/lib/sovagrid-host-image-exports \
                   "$root"/var/lib/.sovagrid-host-restore-staging; do
    if [[ -e $candidate || -L $candidate ]]; then
      [[ -d $candidate && ! -L $candidate &&
         $(stat -c '%u:%g:%a' "$candidate") == 0:0:700 ]] ||
        die 'restore input or staging directory is unsafe'
    fi
  done
  for candidate in "$root"/etc/sovagrid* "$root"/opt/sovagrid* "$root"/var/lib/sovagrid* \
                   "$root"/usr/local/bin/sovagrid* "$root"/usr/local/libexec/sovagrid*; do
    case $candidate in
      "$root"/var/lib/sovagrid-host-backups|"$root"/var/lib/sovagrid-host-image-exports) continue ;;
    esac
    [[ ! -e $candidate && ! -L $candidate ]] || die 'restore target already has SovaGrid state'
  done
  inventory=$(find "$root"/etc/systemd/system -name 'sovagrid-*' -print -quit) ||
    die 'cannot inspect target systemd units'
  [[ -z $inventory ]] ||
    die 'restore target already has SovaGrid units'
  passwd_entries=$(getent passwd) || die 'cannot inspect target user identities'
  group_entries=$(getent group) || die 'cannot inspect target group identities'
  if printf '%s\n' "$passwd_entries" | cut -d: -f1 | grep -Eq '^sovagrid([_-]|$)' ||
     printf '%s\n' "$group_entries" | cut -d: -f1 | grep -Eq '^sovagrid([_-]|$)'; then
    die 'restore target already has SovaGrid identities'
  fi
  if [[ -z $root && -x /usr/bin/docker ]]; then
    restore_local_docker info >/dev/null 2>&1 || die 'existing local Docker daemon must be available to inspect the restore target'
    inventory=$(restore_local_docker ps -a --format '{{.Names}}') || die 'cannot inspect Docker containers'
    if printf '%s\n' "$inventory" | grep -Eq '^sovagrid([-_]|$)'; then die 'restore target has SovaGrid containers'; fi
    inventory=$(restore_local_docker image ls -a --format '{{.Repository}}') || die 'cannot inspect Docker images'
    if printf '%s\n' "$inventory" | grep -Eq '(^|/)sovagrid([-_/]|$)'; then die 'restore target has SovaGrid images'; fi
    inventory=$(restore_local_docker network ls --format '{{.Name}}') || die 'cannot inspect Docker networks'
    if printf '%s\n' "$inventory" | grep -Eq '^sovagrid([-_]|$)'; then die 'restore target has SovaGrid networks'; fi
    inventory=$(restore_local_docker volume ls --format '{{.Name}}') || die 'cannot inspect Docker volumes'
    if printf '%s\n' "$inventory" | grep -Eq '^sovagrid([-_]|$)'; then die 'restore target has SovaGrid volumes'; fi
  elif [[ -z $root ]]; then
    if command -v docker >/dev/null 2>&1; then
      die 'nonstandard Docker installation requires manual inspection before restore setup'
    fi
    restore_retained_docker_empty /
  fi
}

restore_source_and_target_verified() {
  python3 -B -I - "$1" "$2" <<'PY' || die 'reviewed source or restore target changed'
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

from typing import NoReturn, TypedDict, cast

class Component(TypedDict):
    commit: str
    file_count: int

class BundleManifest(TypedDict):
    format: int
    components: dict[str, Component]
    sha256: dict[str, str]

root, expected = Path(sys.argv[1]), sys.argv[2]

def reject(reason: str) -> NoReturn:
    raise SystemExit(reason)

def verify_reviewed_source(root: Path, expected: str, *, anchor: Path = Path('/root'), owner_uid: int = 0) -> None:
    components = frozenset(('sovagrid-blueprint', 'sovagrid-hub', 'sovagrid-web',
                            'sovagrid-agent', 'sovagrid-vpn'))

    def checked_directory(path: Path, *, exact_mode: int | None = None, required_owner: int | None = None) -> None:
        info = path.lstat()
        owner = owner_uid if required_owner is None else required_owner
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or
                (exact_mode is not None and stat.S_IMODE(info.st_mode) != exact_mode) or
                info.st_mode & 0o022):
            reject('unsafe reviewed source directory')

    checked_directory(Path('/'), required_owner=0)
    checked_directory(anchor, exact_mode=0o700)
    try:
        parts = root.relative_to(anchor).parts
    except ValueError:
        reject('reviewed source must be under the private source anchor')
    if not parts:
        reject('reviewed source root is missing')
    cursor = anchor
    for part in parts:
        cursor /= part
        checked_directory(cursor)

    manifest_path = root / 'sovagrid-bundle.json'
    manifest_info = manifest_path.lstat()
    if (not stat.S_ISREG(manifest_info.st_mode) or manifest_info.st_uid != owner_uid or
            manifest_info.st_nlink != 1 or stat.S_IMODE(manifest_info.st_mode) != 0o644 or
            manifest_info.st_size > 512 * 1024):
        reject('unsafe reviewed source manifest')
    raw = manifest_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        reject('reviewed source manifest changed')

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                reject('duplicate reviewed source manifest field')
            result[key] = value
        return result

    value: object = json.loads(raw, object_pairs_hook=unique_object)
    manifest = cast('BundleManifest', value)
    if (not isinstance(manifest, dict) or set(manifest) != {'format', 'components', 'sha256'} or
            type(manifest['format']) is not int or manifest['format'] != 1 or
            not isinstance(manifest['components'], dict) or
            set(manifest['components']) != components or
            not isinstance(manifest['sha256'], dict)):
        reject('invalid reviewed source manifest')
    hashes = manifest['sha256']
    for relative, digest in hashes.items():
        if (not isinstance(relative, str) or relative.startswith('/') or '\x00' in relative or
                any(part in ('', '.', '..') for part in relative.split('/')) or
                relative.split('/')[0] not in components or
                not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            reject('unsafe reviewed source path or hash')
    for component, record in manifest['components'].items():
        if (not isinstance(record, dict) or set(record) != {'commit', 'file_count'} or
                not isinstance(record['commit'], str) or
                not re.fullmatch(r'[0-9a-f]{40}', record['commit']) or
                type(record['file_count']) is not int or
                record['file_count'] != sum(name.startswith(component + '/') for name in hashes)):
            reject('invalid reviewed source component')
    if {entry.name for entry in root.iterdir()} != components | {'sovagrid-bundle.json'}:
        reject('incomplete reviewed source tree')
    seen = set()
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            checked_directory(Path(parent) / name, exact_mode=0o755)
        for name in files:
            item = Path(parent) / name
            info = item.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid or info.st_nlink != 1 or
                    stat.S_IMODE(info.st_mode) not in (0o644, 0o755)):
                reject('unsafe reviewed source file')
            relative = item.relative_to(root).as_posix()
            if relative == 'sovagrid-bundle.json':
                continue
            if relative not in hashes:
                reject('unexpected reviewed source file')
            hasher = hashlib.sha256()
            with item.open('rb') as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    hasher.update(block)
            if hasher.hexdigest() != hashes[relative]:
                reject('reviewed source file changed')
            seen.add(relative)
    if seen != set(hashes):
        reject('reviewed source file list mismatch')

verify_reviewed_source(root, expected)

worker_path = root / 'sovagrid-blueprint/deploy/remote_update_worker.py'
restore_path = root / 'sovagrid-blueprint/deploy/host_restore.py'
for module_name, path in (('sovagrid_restore_source_verifier', worker_path),
                          ('sovagrid_restore_target_checker', restore_path)):
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise SystemExit('restore verifier unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if module_name.endswith('source_verifier'):
        digest, _commits = module.source_manifest(root)
        if digest != expected:
            raise SystemExit('source manifest changed')
    else:
        for target in module.TARGET_NAMESPACES:
            present, unsafe = module._target_path(target)
            if present or unsafe:
                raise SystemExit('restore target is not clean')
PY
}

restore_dependencies_only() {
  local expected=$1 blueprint_dir source_root source_manifest actual_manifest
  local restore_platform_supported=0 restore_pair
  [[ -r /etc/os-release ]] || die 'restore dependency setup requires Ubuntu 22.04, 24.04 or 26.04'
  # This restriction belongs to the archived portable-restore schema only.
  # Ordinary installation is admitted by capabilities above.
  unset ID VERSION_ID
  # shellcheck disable=SC1091
  . /etc/os-release
  SOVAGRID_PORTABLE_PLATFORM_PAIRS='ubuntu:22.04 ubuntu:24.04 ubuntu:26.04'
  for restore_pair in $SOVAGRID_PORTABLE_PLATFORM_PAIRS; do
    if [[ $restore_pair == "${ID:-}:${VERSION_ID:-}" ]]; then restore_platform_supported=1; break; fi
  done
  (( restore_platform_supported )) ||
    die 'restore dependency setup requires Ubuntu 22.04, 24.04 or 26.04'
  [[ -d /run/systemd/system ]] || die 'restore dependency setup requires systemd'
  [[ $expected =~ ^[0-9a-f]{64}$ ]] || die 'expected source manifest must be a SHA-256 digest'
  for tool in sha256sum stat find flock getent grep cut install; do
    command -v "$tool" >/dev/null 2>&1 || die "restore dependency setup requires $tool"
  done
  blueprint_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
  [[ ! -L ${BASH_SOURCE[0]} ]] || die 'restore bootstrap script must be a regular source file'
  source_root=$(dirname -- "$blueprint_dir")
  [[ -d /root && ! -L /root && $(stat -c '%u:%g:%a' /root) == 0:0:700 ]] ||
    die 'restore source requires a private, root-owned /root directory'
  [[ $source_root == /root/* && $source_root != /root && -d $source_root && ! -L $source_root &&
     $(stat -c '%u:%g' "$source_root") == 0:0 ]] ||
    die 'extract the reviewed source bundle under a root-owned /root directory'
  source_manifest=$source_root/sovagrid-bundle.json
  [[ -f $source_manifest && ! -L $source_manifest &&
     $(stat -c '%u:%g:%a:%h' "$source_manifest") == 0:0:644:1 ]] ||
    die 'reviewed source bundle manifest is missing or unsafe'
  actual_manifest=$(sha256sum "$source_manifest" | cut -d' ' -f1) ||
    die 'cannot hash source bundle manifest'
  [[ $actual_manifest == "$expected" ]] || die 'source bundle differs from the reviewed manifest'
  [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} != 1 ]] ||
    die 'restore dependency setup cannot run inside an update transaction'
  installation_lock
  restore_target_empty /
  if command -v python3 >/dev/null 2>&1; then
    restore_source_and_target_verified "$source_root" "$expected"
  fi

  restore_target_empty /
  install_core_dependencies restore
  if [[ ! -x /usr/bin/ss ]]; then
    install_packages 'iproute2 command /usr/bin/ss' iproute2
  fi
  [[ -x /usr/bin/docker && -x /usr/bin/ss ]] ||
    die 'restore requires the Ubuntu Docker and iproute2 binaries in /usr/bin'
  # Prepare the supported archived features without installing SovaGrid units
  # or enabling an interface. Apply rechecks the exact archived requirements.
  if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1 ||
     ! command -v nft >/dev/null 2>&1 ||
     ! /usr/bin/python3 -I -c 'import cryptography' >/dev/null 2>&1; then
    install_packages 'WireGuard wg wg-quick, Python cryptography, nftables' \
      wireguard-tools python3-cryptography nftables
  fi
  command -v wg >/dev/null && command -v wg-quick >/dev/null && command -v nft >/dev/null &&
    /usr/bin/python3 -I -c 'import cryptography' >/dev/null ||
    die 'restore feature dependencies are incomplete'
  restore_source_and_target_verified "$source_root" "$expected"
  restore_target_empty /
  say 'restore dependencies are ready; no SovaGrid account, secret, unit or container was installed'
}

if [[ ${1:-} == --restore-dependencies-only ]]; then
  (( $# == 3 )) && [[ $2 == --expected-source-manifest-sha256 ]] ||
    die 'usage: sudo ./run.sh --restore-dependencies-only --expected-source-manifest-sha256 SHA256'
  restore_dependencies_only "$3"
  exit 0
fi
require_local_docker_target
installation_lock
# An older SSH updater does not snapshot the new timer units. Refuse before
# changing this host if it supervises an upgrade without that rollback support.
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && -f /var/lib/sovagrid/.managed-by-run-sh && ${SOVAGRID_UPDATER_TIMER_SNAPSHOT:-0} != 1 ]]; then
  die 'the SSH updater must support the auto-update timer rollback snapshot'
fi

# An older updater cannot roll back this root service, its request ledger or
# the Hub container's socket mount. Its first upgrade must leave them absent.
backup_broker_marker=/var/lib/sovagrid/.hub-backup-broker-managed-by-run-sh
backup_broker_deferred=0
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && -f /var/lib/sovagrid/.managed-by-run-sh &&
      ${SOVAGRID_HUB_BACKUP_BROKER_SNAPSHOT:-0} != 1 ]]; then
  backup_broker_deferred=1
  for backup_path in "$backup_broker_marker" \
                     /etc/systemd/system/sovagrid-hub-backup-control.socket \
                     /etc/systemd/system/sovagrid-hub-backup-control.service \
                     /var/lib/sovagrid/backups/.broker-requests; do
    [[ ! -e $backup_path && ! -L $backup_path ]] || die 'the supervising updater cannot snapshot the Hub backup broker'
  done
fi
# Older Hub-only updaters cannot restore the dedicated external-Agent writer
# or its operation ledger after a failed source switch. Defer first install.
external_apply_marker=/etc/sovagrid/.external-agent-apply-managed-by-run-sh
external_apply_unit=/etc/systemd/system/sovagrid-external-agent-apply@.service
external_apply_ledger=/var/lib/sovagrid/external-agent-operations
external_apply_deferred=0
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && -f /var/lib/sovagrid/.managed-by-run-sh &&
      ${SOVAGRID_EXTERNAL_APPLY_UNIT_SNAPSHOT:-0} != 1 ]]; then
  external_apply_deferred=1
  for external_path in "$external_apply_marker" "$external_apply_unit" "$external_apply_ledger"; do
    [[ ! -e $external_path && ! -L $external_path ]] || die 'the supervising updater cannot snapshot the external Agent writer'
  done
fi
# A previous worker can deliver this release but cannot restore feed units or
# its anti-replay state. Defer their first installation until the newly
# installed worker supervises an update (or an administrator reruns run.sh).
release_feed_deferred=0
release_feed_marker=/var/lib/sovagrid/.release-feed-units-managed-by-run-sh
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && -f /var/lib/sovagrid/.managed-by-run-sh &&
      ${SOVAGRID_RELEASE_FEED_SNAPSHOT:-0} != 1 ]]; then
  release_feed_deferred=1
  for feed_path in "$release_feed_marker" /etc/sovagrid/release-feed.json \
                   /var/lib/sovagrid/release-feed-state.json \
                   /etc/systemd/system/sovagrid-release-feed.service \
                   /etc/systemd/system/sovagrid-release-feed.timer; do
    [[ ! -e $feed_path && ! -L $feed_path ]] || die 'the supervising updater cannot snapshot existing release-feed state'
  done
fi

# The previous updater knows only Hub/Web images. Its first transition to
# this source may update those two services, but must leave the new gateway
# absent so a rollback cannot strand a third container outside its snapshot.
ssh_gateway_marker=/var/lib/sovagrid/.ssh-gateway-managed-by-run-sh
ssh_gateway_marker_content='SOVAGRID_SSH_GATEWAY_V1'
ssh_gateway_deferred=0
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && -f /var/lib/sovagrid/.managed-by-run-sh &&
      ${SOVAGRID_SSH_GATEWAY_SNAPSHOT:-0} != 1 ]]; then
  ssh_gateway_deferred=1
  [[ ! -e $ssh_gateway_marker && ! -L $ssh_gateway_marker ]] ||
    die 'the supervising updater cannot snapshot the SSH gateway'
fi
if [[ -e $ssh_gateway_marker || -L $ssh_gateway_marker ]]; then
  [[ -f $ssh_gateway_marker && ! -L $ssh_gateway_marker &&
     $(stat -c '%u:%g:%a:%h' "$ssh_gateway_marker") == 0:0:600:1 ]] ||
    die 'SSH gateway marker is unsafe'
  cmp -s -- "$ssh_gateway_marker" <(printf '%s\n' "$ssh_gateway_marker_content") ||
    die 'SSH gateway marker is unsafe'
fi

# A previous updater cannot restore the new root service, socket, or its
# private enrollment journal. Its first upgrade leaves this feature absent.
web_agent_marker=/var/lib/sovagrid/.web-agent-installer-managed-by-run-sh
web_agent_deferred=0
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && -f /var/lib/sovagrid/.managed-by-run-sh &&
      ${SOVAGRID_WEB_AGENT_SNAPSHOT:-0} != 1 ]]; then
  web_agent_deferred=1
  for web_agent_path in "$web_agent_marker" /var/lib/sovagrid/web-agent \
                        /etc/systemd/system/sovagrid-web-agent-control.socket \
                        /etc/systemd/system/sovagrid-web-agent-control.service; do
    [[ ! -e $web_agent_path && ! -L $web_agent_path ]] ||
      die 'the supervising updater cannot snapshot the Web Agent installer'
  done
fi
if [[ -e $web_agent_marker || -L $web_agent_marker ]]; then
  [[ -f $web_agent_marker && ! -L $web_agent_marker &&
     $(stat -c '%u:%g:%a:%h' "$web_agent_marker") == 0:0:600:1 ]] ||
    die 'Web Agent installer marker is unsafe'
  cmp -s -- "$web_agent_marker" <(printf '%s\n' 'SOVAGRID_WEB_AGENT_INSTALL_V1') ||
    die 'Web Agent installer marker is unsafe'
fi

# Reject existing foreign state/cache before systemd can adopt or change them.
web_restore_preflight() {
  local parent namespace
  for parent in /var /var/lib /var/lib/sovagrid /var/lib/sovagrid/web-agent /var/cache; do
    if [[ -e $parent || -L $parent ]]; then
      [[ -d $parent && ! -L $parent && $(stat -c '%u' "$parent") == 0 &&
         -z $(find "$parent" -maxdepth 0 -perm /022 -print -quit) ]] ||
        die 'Web restore namespace ancestor is unsafe'
    fi
  done
  for namespace in /var/lib/sovagrid/web-agent/restores /var/cache/sovagrid-web-restores; do
    if [[ -e $namespace || -L $namespace ]]; then
      [[ -d $namespace && ! -L $namespace &&
         $(stat -c '%u:%g:%a' "$namespace") == 0:0:700 ]] ||
        die 'Web restore private state/cache directory is unsafe'
    fi
  done
}
web_restore_preflight

hub_only=0
with_prometheus=0
with_wireguard=0
with_terminal=0
with_journal=0
with_containers=0
terminal_requested=0
files_requested=0
journal_requested=0
journal_disable_requested=0
containers_requested=0
containers_disable_requested=0
journal_units=()
while (( $# )); do
  case $1 in
    --hub-only) (( ! hub_only )) || die 'duplicate --hub-only'; hub_only=1 ;;
    --with-prometheus) (( ! with_prometheus )) || die 'duplicate --with-prometheus'; with_prometheus=1 ;;
    --with-wireguard) (( ! with_wireguard )) || die 'duplicate --with-wireguard'; with_wireguard=1 ;;
    --with-terminal) (( ! terminal_requested )) || die 'duplicate --with-terminal'; with_terminal=1; terminal_requested=1 ;;
    --with-files) (( ! files_requested )) || die 'duplicate --with-files'; files_requested=1 ;;
    --with-journal) (( ! journal_requested )) || die 'duplicate --with-journal'; journal_requested=1 ;;
    --disable-journal) (( ! journal_disable_requested )) || die 'duplicate --disable-journal'; journal_disable_requested=1 ;;
    --with-containers) (( ! containers_requested )) || die 'duplicate --with-containers'; containers_requested=1 ;;
    --disable-containers) (( ! containers_disable_requested )) || die 'duplicate --disable-containers'; containers_disable_requested=1 ;;
    --journal-unit)
      (( $# >= 2 )) || die '--journal-unit needs one exact .service name'
      [[ $2 =~ ^[A-Za-z0-9_.@-]{1,96}\.service$ ]] || die 'invalid journal unit; use an exact .service name (1–96 characters before suffix)'
      for existing in "${journal_units[@]}"; do [[ $existing != "$2" ]] || die 'duplicate journal unit'; done
      journal_units+=("$2")
      (( ${#journal_units[@]} <= 16 )) || die 'no more than 16 journal units are allowed'
      shift
      ;;
    *) die 'usage: sudo ./run.sh [--hub-only] [--with-prometheus] [--with-wireguard] [--with-terminal] [--with-files] [--with-journal --journal-unit NAME.service ... | --disable-journal] [--with-containers | --disable-containers]' ;;
  esac
  shift
done
if (( journal_requested )); then
  (( ! journal_disable_requested )) || die '--with-journal conflicts with --disable-journal'
  (( ${#journal_units[@]} >= 1 )) || die '--with-journal requires 1–16 --journal-unit NAME.service entries'
  with_journal=1
else
  (( ${#journal_units[@]} == 0 )) || die '--journal-unit requires --with-journal'
fi
if (( ! hub_only )) && [[ -f /etc/sovagrid/.terminal-unit-managed-by-run-sh ]]; then with_terminal=1; fi
if (( ! hub_only && ! journal_disable_requested )) && [[ -f /etc/sovagrid/.journal-managed-by-run-sh ]]; then with_journal=1; fi
(( ! containers_requested || ! containers_disable_requested )) || die '--with-containers conflicts with --disable-containers'
if (( ! hub_only && ! containers_disable_requested )) && [[ -f /etc/sovagrid/.containers-managed-by-run-sh ]]; then with_containers=1; fi
if (( containers_requested )); then with_containers=1; fi
(( ! hub_only || ! with_terminal )) || die '--with-terminal requires the host Agent'
(( ! hub_only || ! files_requested )) || die '--with-files requires the host Agent'
(( ! hub_only || ! journal_requested )) || die '--with-journal requires the host Agent'
(( ! hub_only || ! journal_disable_requested )) || die '--disable-journal requires the host Agent'
(( ! hub_only || ! containers_requested )) || die '--with-containers requires the host Agent'
(( ! hub_only || ! containers_disable_requested )) || die '--disable-containers requires the host Agent'
if (( containers_disable_requested )); then
  [[ -f /etc/sovagrid/.containers-managed-by-run-sh && ! -L /etc/sovagrid/.containers-managed-by-run-sh &&
     $(stat -c '%U:%G:%a' /etc/sovagrid/.containers-managed-by-run-sh) == root:root:600 ]] || die 'no safe SovaGrid-managed container inventory to disable'
fi
if (( journal_disable_requested )); then
  journal_marker=/etc/sovagrid/.journal-managed-by-run-sh
  [[ -f $journal_marker && ! -L $journal_marker &&
     $(stat -c '%U:%G:%a' "$journal_marker") == root:root:600 ]] || die 'no safe SovaGrid-managed journal broker to disable'
  if [[ -e /etc/sovagrid-journal || -L /etc/sovagrid-journal ]]; then
    [[ -d /etc/sovagrid-journal && ! -L /etc/sovagrid-journal &&
       $(stat -c '%u:%a' /etc/sovagrid-journal) == 0:750 ]] || die 'journal policy directory is unsafe'
    [[ -z $(find /etc/sovagrid-journal -mindepth 1 -maxdepth 1 ! -name units.json -print -quit) ]] || die 'journal policy directory has unexpected files'
    if [[ -e /etc/sovagrid-journal/units.json || -L /etc/sovagrid-journal/units.json ]]; then
      [[ -f /etc/sovagrid-journal/units.json && ! -L /etc/sovagrid-journal/units.json &&
         $(stat -c '%u:%a' /etc/sovagrid-journal/units.json) == 0:640 ]] || die 'journal policy file is unsafe'
    fi
  fi
  for managed_unit in sovagrid-journal-control.service sovagrid-journal-control.socket; do
    if [[ -e /etc/systemd/system/$managed_unit || -L /etc/systemd/system/$managed_unit ]]; then
      [[ -f /etc/systemd/system/$managed_unit && ! -L /etc/systemd/system/$managed_unit &&
         $(stat -c '%U:%G:%a' "/etc/systemd/system/$managed_unit") == root:root:644 ]] || die "managed $managed_unit is unsafe"
    fi
  done
fi
# Refuse foreign host units before any ownership marker can be published.
if (( ! hub_only )); then
  if [[ -e /etc/sovagrid/.agent-unit-managed-by-run-sh || -L /etc/sovagrid/.agent-unit-managed-by-run-sh ]]; then
    [[ -f /etc/sovagrid/.agent-unit-managed-by-run-sh && ! -L /etc/sovagrid/.agent-unit-managed-by-run-sh &&
       $(stat -c '%U:%G:%a:%h' /etc/sovagrid/.agent-unit-managed-by-run-sh) == root:root:600:1 ]] || die 'Agent unit marker is unsafe'
  fi
  if [[ ( -e /etc/systemd/system/sovagrid-agent.service || -L /etc/systemd/system/sovagrid-agent.service ) &&
        ! -f /etc/sovagrid/.agent-unit-managed-by-run-sh ]]; then
    die 'an unmanaged sovagrid-agent.service already exists; inspect it before installing the Agent'
  fi
fi
if [[ -e /etc/sovagrid/.vpn-unit-managed-by-run-sh || -L /etc/sovagrid/.vpn-unit-managed-by-run-sh ]]; then
  [[ -f /etc/sovagrid/.vpn-unit-managed-by-run-sh && ! -L /etc/sovagrid/.vpn-unit-managed-by-run-sh &&
     $(stat -c '%U:%G:%a:%h' /etc/sovagrid/.vpn-unit-managed-by-run-sh) == root:root:600:1 ]] || die 'VPN inventory marker is unsafe'
fi
for unit in sovagrid-vpn-status.service sovagrid-vpn-status.timer; do
  if [[ ( -e /etc/systemd/system/$unit || -L /etc/systemd/system/$unit ) &&
        ! -f /etc/sovagrid/.vpn-unit-managed-by-run-sh ]]; then
    die "an unmanaged $unit already exists; inspect it before installing the VPN inventory"
  fi
done
if [[ -e $release_feed_marker || -L $release_feed_marker ]]; then
  [[ -f $release_feed_marker && ! -L $release_feed_marker &&
     $(stat -c '%U:%G:%a:%h' "$release_feed_marker") == root:root:600:1 ]] || die 'release-feed ownership marker is unsafe'
  cmp -s -- "$release_feed_marker" <(printf 'SOVAGRID_RELEASE_FEED_UNITS_V1\n') || die 'release-feed ownership marker is invalid'
fi
for feed_unit in sovagrid-release-feed.service sovagrid-release-feed.timer; do
  feed_destination=/etc/systemd/system/$feed_unit
  if [[ -e $feed_destination || -L $feed_destination ]]; then
    [[ -f $release_feed_marker && -f $feed_destination && ! -L $feed_destination &&
       $(stat -c '%U:%G:%a:%h' "$feed_destination") == root:root:644:1 ]] || die "unmanaged or unsafe release-feed unit: $feed_unit"
  fi
done
if [[ -e $backup_broker_marker || -L $backup_broker_marker ]]; then
  [[ -f $backup_broker_marker && ! -L $backup_broker_marker &&
     $(stat -c '%U:%G:%a:%h' "$backup_broker_marker") == root:root:600:1 ]] || die 'Hub backup broker ownership marker is unsafe'
  cmp -s -- "$backup_broker_marker" <(printf 'SOVAGRID_HUB_BACKUP_BROKER_V1\n') || die 'Hub backup broker ownership marker is invalid'
fi
for backup_unit in sovagrid-hub-backup-control.service sovagrid-hub-backup-control.socket; do
  backup_destination=/etc/systemd/system/$backup_unit
  if [[ -e $backup_destination || -L $backup_destination ]]; then
    [[ -f $backup_broker_marker && -f $backup_destination && ! -L $backup_destination &&
       $(stat -c '%U:%G:%a:%h' "$backup_destination") == root:root:644:1 ]] || die "unmanaged or unsafe Hub backup unit: $backup_unit"
  fi
done
if [[ -e $external_apply_marker || -L $external_apply_marker ]]; then
  [[ -f $external_apply_marker && ! -L $external_apply_marker &&
     $(stat -c '%U:%G:%a:%h' "$external_apply_marker") == root:root:600:1 ]] || die 'external Agent writer marker is unsafe'
  cmp -s -- "$external_apply_marker" <(printf 'SOVAGRID_EXTERNAL_AGENT_APPLY_UNIT_V1\n') || die 'external Agent writer marker is invalid'
fi
if [[ -e $external_apply_unit || -L $external_apply_unit ]]; then
  [[ -f $external_apply_unit && ! -L $external_apply_unit && -f $external_apply_marker &&
     $(stat -c '%U:%G:%a:%h' "$external_apply_unit") == root:root:644:1 ]] || die 'external Agent writer unit is unmanaged or unsafe'
fi
if [[ -e $external_apply_ledger || -L $external_apply_ledger ]]; then
  [[ -d $external_apply_ledger && ! -L $external_apply_ledger && -f $external_apply_marker &&
     $(stat -c '%U:%G:%a' "$external_apply_ledger") == root:root:700 ]] || die 'external Agent writer ledger is unmanaged or unsafe'
fi
for web_agent_unit in sovagrid-web-agent-control.service sovagrid-web-agent-control.socket; do
  destination=/etc/systemd/system/$web_agent_unit
  if [[ -e $destination || -L $destination ]]; then
    [[ -f $web_agent_marker && -f $destination && ! -L $destination &&
       $(stat -c '%U:%G:%a:%h' "$destination") == root:root:644:1 ]] ||
      die "unmanaged or unsafe Web Agent unit: $web_agent_unit"
  fi
done
if (( with_wireguard )); then
  if [[ -e /etc/sovagrid/.vpn-control-managed-by-run-sh || -L /etc/sovagrid/.vpn-control-managed-by-run-sh ]]; then
    [[ -f /etc/sovagrid/.vpn-control-managed-by-run-sh && ! -L /etc/sovagrid/.vpn-control-managed-by-run-sh &&
       $(stat -c '%U:%G:%a:%h' /etc/sovagrid/.vpn-control-managed-by-run-sh) == root:root:600:1 ]] || die 'VPN control marker is unsafe'
  fi
  for unit in sovagrid-vpn-control.service sovagrid-vpn-control.socket; do
    if [[ ( -e /etc/systemd/system/$unit || -L /etc/systemd/system/$unit ) && ! -f /etc/sovagrid/.vpn-control-managed-by-run-sh ]]; then
      die "an unmanaged $unit already exists; inspect it before installing VPN control"
    fi
  done
fi
if (( with_terminal )); then
  if [[ -e /etc/sovagrid/.terminal-unit-managed-by-run-sh || -L /etc/sovagrid/.terminal-unit-managed-by-run-sh ]]; then
    [[ -f /etc/sovagrid/.terminal-unit-managed-by-run-sh && ! -L /etc/sovagrid/.terminal-unit-managed-by-run-sh &&
       $(stat -c '%U:%G:%a:%h' /etc/sovagrid/.terminal-unit-managed-by-run-sh) == root:root:600:1 ]] || die 'terminal unit marker is unsafe'
  fi
  for unit in sovagrid-terminal-control.service sovagrid-terminal-control.socket; do
    if [[ ( -e /etc/systemd/system/$unit || -L /etc/systemd/system/$unit ) && ! -f /etc/sovagrid/.terminal-unit-managed-by-run-sh ]]; then
      die "an unmanaged $unit already exists; inspect it before installing the PTY broker"
    fi
  done
fi
journal_install_preflight() {
  local marker=/etc/sovagrid/.journal-managed-by-run-sh directory=/etc/sovagrid-journal
  local receipt=$directory/.prepared-by-run-sh managed=0 pending=0 unit
  if [[ -e $marker || -L $marker ]]; then
    [[ -f $marker && ! -L $marker && $(stat -c '%U:%G:%a:%h' "$marker") == root:root:600:1 ]] ||
      die 'journal install marker is unsafe'
    managed=1
  fi
  if [[ -e $directory || -L $directory ]]; then
    [[ -d $directory && ! -L $directory && $(stat -c '%U:%G:%a' "$directory") == root:sovagrid-journal:750 ]] ||
      die 'journal policy directory has unsafe ownership or mode'
    if [[ -e $receipt || -L $receipt ]]; then
      [[ -f $receipt && ! -L $receipt && $(stat -c '%U:%G:%a:%h' "$receipt") == root:root:600:1 ]] &&
        printf 'SOVAGRID_JOURNAL_PREPARED_V1\n' | cmp -s - "$receipt" || die 'journal preparation receipt is unsafe'
      pending=1
    fi
    (( managed || pending )) || die 'an unmanaged journal policy directory already exists'
    if (( ! managed )); then
      [[ -z $(find "$directory" -mindepth 1 -maxdepth 1 ! -name .prepared-by-run-sh -print -quit) ]] ||
        die 'pending journal directory has unexpected files'
    fi
  elif (( managed )); then
    die 'managed journal policy directory is missing'
  fi
  for unit in sovagrid-journal-control.service sovagrid-journal-control.socket; do
    if [[ ( -e /etc/systemd/system/$unit || -L /etc/systemd/system/$unit ) && $managed == 0 ]]; then
      die "an unmanaged $unit already exists; inspect it before installing the journal broker"
    fi
  done
  if [[ ( -e $directory/units.json || -L $directory/units.json ) && $managed == 0 ]]; then
    die 'an unmanaged journal policy already exists; inspect it before installing the journal broker'
  fi
}

installation_sync() {
  /usr/bin/python3 -B -I - "$@" <<'PY_SYNC'
import os, sys
for path in sys.argv[1:]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
PY_SYNC
}

journal_install_prepare() (
  # This is durable ownership intent, before policy, units or activation.
  # A receipt moves with a new directory so an interrupted marker write can retry.
  local marker=/etc/sovagrid/.journal-managed-by-run-sh directory=/etc/sovagrid-journal
  journal_prepare_stage=
  journal_marker_stage=
  journal_install_preflight
  [[ -d /etc && ! -L /etc && $(stat -c '%U' /etc) == root &&
     -z $(find /etc -maxdepth 0 -perm /022 -print -quit) &&
     -d /etc/sovagrid && ! -L /etc/sovagrid && $(stat -c '%U:%G:%a' /etc/sovagrid) == root:sovagrid:750 ]] ||
    die 'journal preparation parent is unsafe'
  trap 'if [[ -n $journal_marker_stage && -f $journal_marker_stage && ! -L $journal_marker_stage ]]; then rm -f -- "$journal_marker_stage"; fi
        if [[ -n $journal_prepare_stage && -d $journal_prepare_stage && ! -L $journal_prepare_stage ]]; then rm -f -- "$journal_prepare_stage/.prepared-by-run-sh"; rmdir -- "$journal_prepare_stage" 2>/dev/null || true; fi' EXIT
  if [[ ! -e $directory && ! -L $directory ]]; then
    journal_prepare_stage=$(mktemp -d /etc/.sovagrid-journal-prepare.XXXXXXXX)
    printf 'SOVAGRID_JOURNAL_PREPARED_V1\n' > "$journal_prepare_stage/.prepared-by-run-sh"
    chown root:root "$journal_prepare_stage/.prepared-by-run-sh"
    chmod 0600 "$journal_prepare_stage/.prepared-by-run-sh"
    chown root:sovagrid-journal "$journal_prepare_stage"
    chmod 0750 "$journal_prepare_stage"
    installation_sync "$journal_prepare_stage/.prepared-by-run-sh" "$journal_prepare_stage"
    mv -Tn -- "$journal_prepare_stage" "$directory"
    [[ ! -e $journal_prepare_stage && ! -L $journal_prepare_stage ]] || die 'journal policy directory appeared during preparation'
    journal_prepare_stage=
    installation_sync /etc
  fi
  journal_install_preflight
  if [[ ! -e $marker && ! -L $marker ]]; then
    journal_marker_stage=$(mktemp /etc/sovagrid/.journal-marker.XXXXXXXX)
    chown root:root "$journal_marker_stage"
    chmod 0600 "$journal_marker_stage"
    installation_sync "$journal_marker_stage"
    mv -Tn -- "$journal_marker_stage" "$marker"
    [[ ! -e $journal_marker_stage && ! -L $journal_marker_stage ]] || die 'journal marker appeared during preparation'
    journal_marker_stage=
  fi
  journal_install_preflight
  installation_sync "$marker" /etc/sovagrid
  rm -f -- "$directory/.prepared-by-run-sh"
  installation_sync "$directory"
)

if (( with_journal )); then
  journal_install_preflight
fi
container_inventory_preflight() {
  local marker=/etc/sovagrid/.containers-managed-by-run-sh directory=/var/lib/sovagrid-containers
  local receipt=$directory/.prepared-by-run-sh managed=0 pending=0 container_unit
  if [[ -e $marker || -L $marker ]]; then
    [[ -f $marker && ! -L $marker && $(stat -c '%U:%G:%a:%h' "$marker") == root:root:600:1 ]] ||
      die 'container inventory marker is unsafe'
    managed=1
  fi
  if [[ -e $directory || -L $directory ]]; then
    [[ -d $directory && ! -L $directory && $(stat -c '%U:%G:%a' "$directory") == root:sovagrid:750 ]] ||
      die 'container inventory directory is unmanaged or unsafe'
    if [[ -e $receipt || -L $receipt ]]; then
      [[ -f $receipt && ! -L $receipt && $(stat -c '%U:%G:%a:%h' "$receipt") == root:root:600:1 ]] &&
        printf 'SOVAGRID_CONTAINER_PREPARED_V1\n' | cmp -s - "$receipt" || die 'container inventory preparation receipt is unsafe'
      pending=1
    fi
    (( managed || pending )) || die 'container inventory directory is unmanaged or unsafe'
    [[ -z $(find "$directory" -mindepth 1 -maxdepth 1 ! -name snapshot.json ! -name .prepared-by-run-sh -print -quit) ]] ||
      die 'container inventory directory has unexpected files'
    if [[ -e $directory/snapshot.json || -L $directory/snapshot.json ]]; then
      (( managed )) && [[ -f $directory/snapshot.json && ! -L $directory/snapshot.json &&
        $(stat -c '%U:%G:%a:%h' "$directory/snapshot.json") == root:sovagrid:640:1 ]] || die 'container inventory snapshot is unsafe'
    fi
  elif (( containers_disable_requested || managed )); then
    die 'managed container inventory directory is missing'
  fi
  for container_unit in sovagrid-container-inventory.service sovagrid-container-inventory.timer; do
    if [[ -e /etc/systemd/system/$container_unit || -L /etc/systemd/system/$container_unit ]]; then
      (( managed )) || die "an unmanaged $container_unit already exists"
      [[ -f /etc/systemd/system/$container_unit && ! -L /etc/systemd/system/$container_unit &&
         $(stat -c '%U:%G:%a' "/etc/systemd/system/$container_unit") == root:root:644 ]] || die "$container_unit is unsafe"
    fi
  done
}

container_inventory_sync() {
  /usr/bin/python3 -B -I - "$@" <<'PY_SYNC'
import os, sys
for path in sys.argv[1:]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
PY_SYNC
}

container_inventory_prepare() (
  # Publish ownership intent, never successful activation. An internal receipt
  # travels atomically with a fresh directory across interruption before marker publication.
  local marker=/etc/sovagrid/.containers-managed-by-run-sh directory=/var/lib/sovagrid-containers
  container_inventory_stage=
  container_inventory_marker_stage=
  container_inventory_preflight
  [[ -d /var/lib && ! -L /var/lib && $(stat -c '%U' /var/lib) == root &&
     -z $(find /var/lib -maxdepth 0 -perm /022 -print -quit) &&
     -d /etc/sovagrid && ! -L /etc/sovagrid && $(stat -c '%U:%G:%a' /etc/sovagrid) == root:sovagrid:750 ]] ||
    die 'container inventory preparation parent is unsafe'
  trap 'if [[ -n $container_inventory_marker_stage && -f $container_inventory_marker_stage && ! -L $container_inventory_marker_stage ]]; then rm -f -- "$container_inventory_marker_stage"; fi
        if [[ -n $container_inventory_stage && -d $container_inventory_stage && ! -L $container_inventory_stage ]]; then rm -f -- "$container_inventory_stage/.prepared-by-run-sh"; rmdir -- "$container_inventory_stage" 2>/dev/null || true; fi' EXIT
  if [[ ! -e $directory && ! -L $directory ]]; then
    container_inventory_stage=$(mktemp -d /var/lib/.sovagrid-container-prepare.XXXXXXXX)
    printf 'SOVAGRID_CONTAINER_PREPARED_V1\n' > "$container_inventory_stage/.prepared-by-run-sh"
    chown root:root "$container_inventory_stage/.prepared-by-run-sh"
    chmod 0600 "$container_inventory_stage/.prepared-by-run-sh"
    chown root:sovagrid "$container_inventory_stage"
    chmod 0750 "$container_inventory_stage"
    container_inventory_sync "$container_inventory_stage/.prepared-by-run-sh" "$container_inventory_stage"
    mv -Tn -- "$container_inventory_stage" "$directory"
    [[ ! -e $container_inventory_stage && ! -L $container_inventory_stage ]] || die 'container inventory directory appeared during preparation'
    container_inventory_stage=
    container_inventory_sync /var/lib
  fi
  container_inventory_preflight
  if [[ ! -e $marker && ! -L $marker ]]; then
    container_inventory_marker_stage=$(mktemp /etc/sovagrid/.containers-marker.XXXXXXXX)
    chown root:root "$container_inventory_marker_stage"
    chmod 0600 "$container_inventory_marker_stage"
    container_inventory_sync "$container_inventory_marker_stage"
    mv -Tn -- "$container_inventory_marker_stage" "$marker"
    [[ ! -e $container_inventory_marker_stage && ! -L $container_inventory_marker_stage ]] ||
      die 'container inventory marker appeared during preparation'
    container_inventory_marker_stage=
  fi
  container_inventory_preflight
  container_inventory_sync "$marker" /etc/sovagrid
  rm -f -- "$directory/.prepared-by-run-sh"
  container_inventory_sync "$directory"
)

if (( with_containers || containers_disable_requested )); then
  container_inventory_preflight
fi

blueprint_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source_root=$(dirname -- "$blueprint_dir")
compose_file="$blueprint_dir/deploy/compose.yaml"
telegram_file="$blueprint_dir/deploy/compose.telegram.yaml"
deploy_env=/etc/sovagrid/deploy.env
bot_token=/etc/sovagrid-hub/bot.token
admin_password=/etc/sovagrid/admin-password

# Manual installer runs take the same candidate lock as backup create, full
# update and offline restore, before dependencies, identities or data change.
# Lock order: installation -> candidate -> public Web.
[[ -d /opt && ! -L /opt && $(stat -c '%u:%g:%a' /opt) == 0:0:755 ]] || \
  die '/opt must be a root-owned directory with mode 0755'
if (( ! backup_broker_deferred )) && [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} != 1 ]]; then
  candidate_root=/opt/sovagrid-candidates
  if [[ -e $candidate_root || -L $candidate_root ]]; then
    [[ -d $candidate_root && ! -L $candidate_root &&
       $(stat -c '%U:%G:%a' "$candidate_root") == root:root:700 ]] || die 'unsafe candidate directory for Hub backups'
  else
    install -d -o root -g root -m 0700 "$candidate_root"
  fi
  [[ ! -L $candidate_root/.lock ]] || die 'unsafe candidate lock for Hub backups'
  # A lock inherited from another installer must retain its original mode;
  # create only a missing lock with explicit permissions before opening it.
  if [[ ! -e $candidate_root/.lock ]]; then
    install -o root -g root -m 0600 /dev/null "$candidate_root/.lock"
  fi
  exec 9>>"$candidate_root/.lock"
  candidate_lock_metadata=$(stat -c '%u:%g:%a:%h' -- "$candidate_root/.lock") || die 'cannot inspect candidate lock for Hub backups'
  [[ -f $candidate_root/.lock && $candidate_lock_metadata == 0:0:600:1 ]] || die "unsafe candidate lock for Hub backups ($candidate_lock_metadata)"
  flock -x -w 180 9 || die 'another SovaGrid update, restore or backup is running'
fi

install_core_dependencies
docker() { restore_local_docker "$@"; }
install_wireguard_dependencies

for repo in sovagrid-hub sovagrid-web sovagrid-agent sovagrid-vpn; do
  path="$source_root/$repo"
  [[ ! -L $path ]] || die "$path is a symlink; use a real checkout"
  if [[ ! -d $path ]]; then
    [[ ${SOVAGRID_FETCH_MISSING:-0} == 1 ]] || die "missing $path; place the repos beside sovagrid-blueprint or set SOVAGRID_FETCH_MISSING=1"
    github_owner=${SOVAGRID_GITHUB_OWNER:-sovagrid}
    [[ $github_owner =~ ^[A-Za-z0-9-]+$ ]] || die 'invalid GitHub owner name'
    if ! command -v git >/dev/null 2>&1; then
      install_packages 'git for SOVAGRID_FETCH_MISSING' git
    fi
    say "cloning $repo from GitHub over HTTPS"
    git clone -- "https://github.com/${github_owner}/${repo}.git" "$path"
  fi
done
[[ -f $source_root/sovagrid-hub/Dockerfile && -f $source_root/sovagrid-web/Dockerfile ]] || die 'Hub or Web Dockerfile is missing'
[[ -f $source_root/sovagrid-agent/deploy/sovagrid-agent.service ]] || die 'Agent systemd unit is missing'
if (( with_terminal )); then
  for unit in sovagrid-terminal-control.service sovagrid-terminal-control.socket; do
    [[ -f $source_root/sovagrid-agent/deploy/$unit && ! -L $source_root/sovagrid-agent/deploy/$unit ]] || die "terminal broker $unit is missing"
  done
fi
if (( with_journal )); then
  for source_file in sovagrid_agent/journal_broker.py deploy/sovagrid-journal-control.service deploy/sovagrid-journal-control.socket; do
    [[ -f $source_root/sovagrid-agent/$source_file && ! -L $source_root/sovagrid-agent/$source_file ]] || die "journal broker source $source_file is missing or a symlink"
  done
fi
if (( with_containers )); then
  for source_file in sovagrid_agent/containers.py sovagrid_agent/container_collector.py deploy/sovagrid-container-inventory.service deploy/sovagrid-container-inventory.timer; do
    [[ -f $source_root/sovagrid-agent/$source_file && ! -L $source_root/sovagrid-agent/$source_file ]] || die "container inventory source $source_file is missing or a symlink"
  done
  for code_dir in /opt/sovagrid-agent /opt/sovagrid-agent/sovagrid_agent; do
    if [[ -e $code_dir || -L $code_dir ]]; then
      [[ -d $code_dir && ! -L $code_dir && $(stat -c '%U:%G:%a' "$code_dir") == root:root:755 ]] || die "collector code directory is unsafe: $code_dir"
    fi
  done
fi
[[ -f $source_root/sovagrid-vpn/deploy/sovagrid-vpn-status.service && -f $source_root/sovagrid-vpn/deploy/sovagrid-vpn-status.timer ]] || die 'VPN inventory systemd units are missing'
[[ -f $source_root/sovagrid-vpn/deploy/install-wireguard-control.py &&
   -f $source_root/sovagrid-vpn/sovagrid_vpn/wireguard_install.py &&
   ! -L $source_root/sovagrid-vpn/deploy/install-wireguard-control.py &&
   ! -L $source_root/sovagrid-vpn/sovagrid_vpn/wireguard_install.py ]] ||
  die 'managed WireGuard installer source is missing or a symlink'
for auto_file in auto_update.py remote_update_worker.py managed_security_state.py runtime_locks.py runtime_admission.py service_accounts.py sovagrid-auto-update.service sovagrid-auto-update.timer \
                 release_feed.py sovagrid-release-feed.service sovagrid-release-feed.timer \
                 sovagrid-hub-backup-control.socket sovagrid-hub-backup-control.service compose.backup.yaml \
                 external_agent_operation.py sovagrid-external-agent-apply@.service; do
  [[ -f $source_root/sovagrid-blueprint/deploy/$auto_file && ! -L $source_root/sovagrid-blueprint/deploy/$auto_file ]] || die "auto-update source $auto_file is missing or a symlink"
done
for web_agent_file in web_agent_bundle.py web_agent_jobs.py web_agent_local_rpc.py web_agent_target_ssh.py \
                      web_agent_service.py web_vpn_source.py web_agent_features.py web_wireguard_control.py web_amnezia_provision.py \
                      vpn_source_install.py vpn_source_maintenance.py sovagrid-web-agent-control.socket \
                      sovagrid-web-agent-control.service compose.web-agent.yaml; do
  [[ -f $source_root/sovagrid-blueprint/deploy/$web_agent_file &&
     ! -L $source_root/sovagrid-blueprint/deploy/$web_agent_file ]] ||
    die "Web Agent source $web_agent_file is missing or a symlink"
done
for web_restore_file in \
    sovagrid-blueprint/deploy/web_restore.py \
    sovagrid-blueprint/deploy/host_restore.py \
    sovagrid-blueprint/deploy/host_backup.py \
    sovagrid-blueprint/deploy/host_image_export.py \
    sovagrid-blueprint/deploy/host_backup_orchestrator.py \
    sovagrid-blueprint/deploy/public_web.py \
    sovagrid-blueprint/deploy/runtime_locks.py \
    sovagrid-blueprint/deploy/web_agent_target_ssh.py \
    sovagrid-blueprint/deploy/web_agent_local_rpc.py \
    sovagrid-blueprint/deploy/web_agent_bundle.py \
    sovagrid-blueprint/deploy/web_agent_service.py \
    sovagrid-blueprint/deploy/web_agent_features.py \
    sovagrid-blueprint/deploy/remote_update_worker.py \
    sovagrid-blueprint/deploy/portable_restore_bootstrap.sh \
    sovagrid-blueprint/deploy/portable_restore_receiver.py \
    sovagrid-blueprint/deploy/portable_restore_target.py \
    sovagrid-blueprint/deploy/portable_restore_retry.py \
    sovagrid-blueprint/deploy/portable_restore_apply.py \
    sovagrid-blueprint/deploy/portable_restore_runtime.py \
    sovagrid-blueprint/deploy/portable_restore_shadow.py \
    sovagrid-blueprint/deploy/portable_restore_compose.py \
    sovagrid-blueprint/deploy/portable_restore_queue.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/__init__.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/agent_enrollment.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/agent_rpc.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/askpass.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/core.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/ssh_route.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/enrollment_api.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/remote_feature_api.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/enrollment_journal.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/enrollment_protocol.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/installer.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/remote_update.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/server_status.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/server_timer.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/approved_manifest.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/auto_update.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/host_backup.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/host_backup_remote.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/host_backup_request.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/host_backup_transfer.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/hub_backup.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/hub_backup_remote.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/local_operations.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/portable_restore.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/promotion.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/promotion_protocol.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/promotion_remote.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/release_feed_remote.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/theme.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/enrollment_types.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/enrollment_records.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/public_web_types.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/windows_types.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/remote_feature_types.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/host_backup_types.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/portable_restore_types.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/installer_transport.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/ssh_grant.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/keygen.py \
    sovagrid-blueprint/vendor/connect/sovagrid_connect/platform_types.py \
    sovagrid-blueprint/vendor/connect/SOURCE.json \
    sovagrid-blueprint/deploy/web_assets.py; do
  [[ -f $source_root/$web_restore_file && ! -L $source_root/$web_restore_file ]] ||
    die "Web restore source $web_restore_file is missing or a symlink"
done
python3 -B -I "$blueprint_dir/deploy/web_assets.py" "$source_root/sovagrid-web" ||
  die 'Web Agent and restore assets are incomplete or unsafe'
for amnezia_provision_file in deploy/sovagrid-amnezia-provision sovagrid_vpn/amnezia_provision.py; do
  [[ -f $source_root/sovagrid-vpn/$amnezia_provision_file &&
     ! -L $source_root/sovagrid-vpn/$amnezia_provision_file ]] ||
    die "Amnezia provisioner source $amnezia_provision_file is missing or a symlink"
done
if [[ $source_root != /opt/sovagrid-src ]]; then
  [[ ! -e $web_agent_marker && ! -L $web_agent_marker ]] ||
    die 'managed Web Agent installer requires /opt/sovagrid-src'
  web_agent_deferred=1
elif [[ ! -f $source_root/sovagrid-bundle.json || -L $source_root/sovagrid-bundle.json ]]; then
  [[ ! -e $web_agent_marker && ! -L $web_agent_marker ]] ||
    die 'managed Web Agent installer lost its source manifest'
  web_agent_deferred=1
fi
if (( ! backup_broker_deferred )) && [[ $source_root != /opt/sovagrid-src ]]; then
  [[ ! -e $backup_broker_marker && ! -L $backup_broker_marker ]] || die 'managed Hub backup broker requires /opt/sovagrid-src'
  backup_broker_deferred=1
fi
# Browser SSH issues its grant through the managed Hub Compose path. A
# checkout elsewhere may still build Hub/Web for testing, but cannot start a
# gateway that would silently target a different installation.
if [[ $source_root != /opt/sovagrid-src ]]; then
  [[ ! -e $ssh_gateway_marker && ! -L $ssh_gateway_marker ]] ||
    die 'managed SSH gateway requires /opt/sovagrid-src'
  ssh_gateway_deferred=1
fi
if (( ! ssh_gateway_deferred )); then
  for source_file in Dockerfile.ssh-gateway gateway/package.json gateway/package-lock.json gateway/server.js; do
    [[ -f $source_root/sovagrid-web/$source_file && ! -L $source_root/sovagrid-web/$source_file ]] ||
      die "SSH gateway source is missing or unsafe: $source_file"
  done
  [[ -f $source_root/sovagrid-web/deploy/Caddyfile.container &&
     ! -L $source_root/sovagrid-web/deploy/Caddyfile.container ]] ||
    die 'SSH gateway Caddy route source is missing or unsafe'
  grep -Fq '@browser_ssh path /api/v1/browser-ssh/*' \
    "$source_root/sovagrid-web/deploy/Caddyfile.container" ||
    die 'SSH gateway Caddy route is missing'
fi
# An independently updated Blueprint can be paired with an older, verified
# Hub source that predates the restricted broker. Keep that upgrade usable;
# the broker is installed once a compatible Hub arrives.
if (( ! backup_broker_deferred )) &&
   [[ -L $source_root/sovagrid-hub/sovagrid_hub/backup_broker.py ]]; then
  die 'Hub backup broker source is a symlink'
fi
if (( ! backup_broker_deferred )) &&
   [[ ! -f $source_root/sovagrid-hub/sovagrid_hub/backup_broker.py ]]; then
  [[ ! -e $backup_broker_marker && ! -L $backup_broker_marker ]] || die 'managed Hub backup broker source is missing'
  backup_broker_deferred=1
fi
systemd-analyze verify "$source_root/sovagrid-blueprint/deploy/sovagrid-release-feed.service" \
                       "$source_root/sovagrid-blueprint/deploy/sovagrid-release-feed.timer" || die 'release-feed systemd units are invalid'
if [[ -e /etc/sovagrid/release-feed.json || -L /etc/sovagrid/release-feed.json ]]; then
  python3 -I "$source_root/sovagrid-blueprint/deploy/release_feed.py" status >/dev/null || die 'release-feed opt-in state is unsafe'
fi

install_release_feed_units() {
  if (( release_feed_deferred )); then
    say 'signed release discovery installation deferred until its rollback snapshot is available'
    return
  fi
  local feed_source feed_unit feed_destination feed_temporary
  if [[ ! -f $release_feed_marker ]]; then
    feed_temporary=$(mktemp "$release_feed_marker.XXXXXXXX")
    printf 'SOVAGRID_RELEASE_FEED_UNITS_V1\n' > "$feed_temporary"
    chown root:root "$feed_temporary"
    chmod 0600 "$feed_temporary"
    mv -Tf -- "$feed_temporary" "$release_feed_marker"
  fi
  for feed_unit in sovagrid-release-feed.service sovagrid-release-feed.timer; do
    feed_source="$source_root/sovagrid-blueprint/deploy/$feed_unit"
    feed_destination="/etc/systemd/system/$feed_unit"
    feed_temporary=$(mktemp "$feed_destination.XXXXXXXX")
    if ! install -o root -g root -m 0644 "$feed_source" "$feed_temporary" ||
       ! mv -Tf -- "$feed_temporary" "$feed_destination"; then
      rm -f -- "$feed_temporary"
      die "release-feed unit $feed_unit could not be installed"
    fi
  done
  systemctl daemon-reload
  if [[ ! -e /etc/sovagrid/release-feed.json && ! -L /etc/sovagrid/release-feed.json ]]; then
    systemctl disable --now sovagrid-release-feed.timer || die 'release-feed timer could not be disabled'
    ! systemctl is-active --quiet sovagrid-release-feed.timer || die 'release-feed timer unexpectedly remained active'
  else
    systemctl is-enabled --quiet sovagrid-release-feed.timer || die 'opted-in release-feed timer is not enabled'
    systemctl is-active --quiet sovagrid-release-feed.timer || die 'opted-in release-feed timer is not active'
  fi
  say 'signed release discovery units installed; subscription requires explicit enable in the client'
}

install_backup_broker() {
  if (( backup_broker_deferred )); then
    say 'Hub backup browser access deferred until a managed source and rollback snapshot are available'
    return
  fi
  local path unit source destination temporary
  [[ -f $source_root/sovagrid-hub/sovagrid_hub/backup_broker.py &&
     ! -L $source_root/sovagrid-hub/sovagrid_hub/backup_broker.py ]] || die 'Hub backup broker source is missing or a symlink'
  for path in /opt "$source_root" "$source_root/sovagrid-hub"; do
    [[ -d $path && ! -L $path && $(stat -c '%u' "$path") == 0 &&
       -z $(find "$path" -maxdepth 0 -perm /022 -print -quit) ]] || die "Hub backup broker code ancestor is writable or untrusted: $path"
  done
  [[ -z $(find "$source_root/sovagrid-hub/sovagrid_hub" \
                \( ! -user root -o -perm /022 -o \( ! -type f -a ! -type d \) \) \
                -print -quit) ]] || die 'Hub backup broker Python package must contain only root-owned, non-writable files and directories'
  for path in /opt/sovagrid-candidates /var/lib/sovagrid/backups \
              /var/lib/sovagrid-host-backup-operations; do
    if [[ -e $path || -L $path ]]; then
      [[ -d $path && ! -L $path && $(stat -c '%U:%G:%a' "$path") == root:root:700 ]] || die "unsafe Hub backup directory: $path"
    else
      install -d -o root -g root -m 0700 "$path"
    fi
  done
  if [[ -e /var/lib/sovagrid/backups/.broker-requests || -L /var/lib/sovagrid/backups/.broker-requests ]]; then
    [[ -f $backup_broker_marker && -d /var/lib/sovagrid/backups/.broker-requests &&
       ! -L /var/lib/sovagrid/backups/.broker-requests &&
       $(stat -c '%U:%G:%a' /var/lib/sovagrid/backups/.broker-requests) == root:root:700 ]] || die 'Hub backup request ledger is unmanaged or unsafe'
  fi
  systemd-analyze verify "$blueprint_dir/deploy/sovagrid-hub-backup-control.socket" \
                         "$blueprint_dir/deploy/sovagrid-hub-backup-control.service" || die 'Hub backup broker systemd units are invalid'
  if [[ ! -f $backup_broker_marker ]]; then
    temporary=$(mktemp "$backup_broker_marker.XXXXXXXX")
    printf 'SOVAGRID_HUB_BACKUP_BROKER_V1\n' > "$temporary"
    chown root:root "$temporary"
    chmod 0600 "$temporary"
    mv -Tf -- "$temporary" "$backup_broker_marker"
  fi
  for unit in sovagrid-hub-backup-control.socket sovagrid-hub-backup-control.service; do
    source="$blueprint_dir/deploy/$unit"
    destination="/etc/systemd/system/$unit"
    temporary=$(mktemp "$destination.XXXXXXXX")
    if ! install -o root -g root -m 0644 "$source" "$temporary" ||
       ! mv -Tf -- "$temporary" "$destination"; then
      rm -f -- "$temporary"
      die "Hub backup broker unit $unit could not be installed"
    fi
  done
  systemctl daemon-reload
  systemctl enable --now sovagrid-hub-backup-control.socket || die 'Hub backup socket could not start'
  systemctl restart sovagrid-hub-backup-control.service || die 'Hub backup broker could not start'
  systemctl is-active --quiet sovagrid-hub-backup-control.socket || die 'Hub backup socket is inactive'
  systemctl is-active --quiet sovagrid-hub-backup-control.service || die 'Hub backup broker is inactive'
  [[ -S /run/sovagrid-hub-backup/control.sock && ! -L /run/sovagrid-hub-backup/control.sock &&
     $(stat -c '%U:%G:%a' /run/sovagrid-hub-backup/control.sock) == root:sovagrid-hub:660 ]] || die 'Hub backup socket has unsafe permissions'
  say 'restricted Hub backup broker is ready'
}

install_web_agent_service() {
  if (( web_agent_deferred )); then
    say 'Web Agent installation waits for a managed source and rollback snapshot'
    return
  fi
  local unit source destination temporary
  [[ $source_root == /opt/sovagrid-src && -f $source_root/sovagrid-bundle.json &&
     ! -L $source_root/sovagrid-bundle.json ]] ||
    die 'Web Agent installation requires the verified managed source bundle'
  for source in /opt /opt/sovagrid-src "$blueprint_dir" "$blueprint_dir/deploy"; do
    [[ -d $source && ! -L $source && $(stat -c '%u' "$source") == 0 &&
       -z $(find "$source" -maxdepth 0 -perm /022 -print -quit) ]] ||
      die "Web Agent source ancestor is writable or untrusted: $source"
  done
  if [[ -e /var/lib/sovagrid/web-agent || -L /var/lib/sovagrid/web-agent ]]; then
    [[ -d /var/lib/sovagrid/web-agent && ! -L /var/lib/sovagrid/web-agent &&
       $(stat -c '%U:%G:%a' /var/lib/sovagrid/web-agent) == root:root:700 ]] ||
      die 'Web Agent private directory is unsafe'
  else
    install -d -o root -g root -m 0700 /var/lib/sovagrid/web-agent
  fi
  if [[ ! -f $web_agent_marker ]]; then
    temporary=$(mktemp "$web_agent_marker.XXXXXXXX")
    printf 'SOVAGRID_WEB_AGENT_INSTALL_V1\n' > "$temporary"
    chown root:root "$temporary"
    chmod 0600 "$temporary"
    mv -Tf -- "$temporary" "$web_agent_marker"
  fi
  web_restore_preflight
  systemd-analyze verify "$blueprint_dir/deploy/sovagrid-web-agent-control.socket" \
                         "$blueprint_dir/deploy/sovagrid-web-agent-control.service" ||
    die 'Web Agent systemd units are invalid'
  for unit in sovagrid-web-agent-control.socket sovagrid-web-agent-control.service; do
    source="$blueprint_dir/deploy/$unit"
    destination="/etc/systemd/system/$unit"
    temporary=$(mktemp "$destination.XXXXXXXX")
    if ! install -o root -g root -m 0644 "$source" "$temporary" ||
       ! mv -Tf -- "$temporary" "$destination"; then
      rm -f -- "$temporary"
      die "Web Agent unit $unit could not be installed"
    fi
  done
  systemctl daemon-reload
  systemctl enable --now sovagrid-web-agent-control.socket ||
    die 'Web Agent socket could not start'
  systemctl restart sovagrid-web-agent-control.service ||
    die 'Web Agent service could not start'
  systemctl is-active --quiet sovagrid-web-agent-control.socket ||
    die 'Web Agent socket is inactive'
  systemctl is-active --quiet sovagrid-web-agent-control.service ||
    die 'Web Agent service is inactive'
  [[ -S /run/sovagrid-web-agent/control.sock && ! -L /run/sovagrid-web-agent/control.sock &&
     $(stat -c '%U:%G:%a' /run/sovagrid-web-agent/control.sock) == root:sovagrid-web-agent:660 ]] ||
    die 'Web Agent socket has unsafe permissions'
  say 'Web Agent installer is ready for reviewed SSH enrollment'
}

# Record only identities actually created by this installation. Matching
# pre-existing accounts stay outside its removal ownership.
reserve_identity() {
  python3 -B -I "$blueprint_dir/deploy/service_accounts.py" ensure-fixed "$1" ||
    die 'could not reserve a tracked SovaGrid service identity'
}
reserve_identity hub
reserve_identity web
if (( ! web_agent_deferred )); then
  python3 -B -I "$blueprint_dir/deploy/service_accounts.py" ensure-group ||
    die 'could not reserve the tracked Web Agent group'
fi
if (( with_terminal )); then
  reserve_identity shell
  [[ $(id -nG sovagrid-shell) == sovagrid-shell ]] || die 'sovagrid-shell must not have supplementary groups'
fi
if (( with_journal )); then
  reserve_identity journal
  getent group systemd-journal >/dev/null || die 'systemd-journal group is unavailable on this host'
fi
python3 -B -I "$blueprint_dir/deploy/service_accounts.py" ensure-agent ||
  die 'could not reserve the tracked Agent identity'
if (( with_journal )); then
  for broad_group in systemd-journal adm; do
    if id -nG sovagrid | tr ' ' '\n' | grep -Fxq "$broad_group"; then
      die "Agent user already has broad $broad_group access; remove it before enabling the narrow journal broker"
    fi
  done
fi
if (( with_containers )); then
  getent group docker >/dev/null || die 'Docker socket group is unavailable for the isolated container collector'
  for broad_group in docker podman; do
    if id -nG sovagrid | tr ' ' '\n' | grep -Fxq "$broad_group"; then
      die "Agent user already has broad $broad_group access; container inventory requires a separate root collector"
    fi
  done
fi

install -d -o root -g root -m 0700 /var/lib/sovagrid
python3 -B -I "$source_root/sovagrid-blueprint/deploy/runtime_admission.py" prepare
install -d -o sovagrid-hub -g sovagrid-hub -m 0700 /var/lib/sovagrid/hub
install -d -o root -g sovagrid-hub -m 0750 /var/lib/sovagrid/vpn
install -d -o sovagrid-web -g sovagrid-web -m 0700 /var/lib/sovagrid/caddy
install -d -o root -g sovagrid -m 0750 /etc/sovagrid
install -d -o root -g sovagrid-hub -m 0750 /etc/sovagrid-hub
[[ ! -L /var/lib/sovagrid-agent ]] || die 'Agent data directory must not be a symlink'
if (( ! hub_only )); then
  install -d -o sovagrid -g sovagrid -m 0700 /var/lib/sovagrid-agent
fi
if (( files_requested )); then
  [[ ! -L /var/lib/sovagrid-agent/files ]] || die 'Agent file root must not be a symlink'
  install -d -o sovagrid -g sovagrid -m 0700 /var/lib/sovagrid-agent/files
  [[ $(stat -c '%U:%G:%a' /var/lib/sovagrid-agent/files) == sovagrid:sovagrid:700 ]] || die 'Agent file root has unsafe ownership or mode'
fi
if (( with_terminal )); then
  install -d -o sovagrid-shell -g sovagrid-shell -m 0700 /var/lib/sovagrid-shell
fi
if (( with_journal )); then
  journal_install_prepare
fi
if (( with_containers || containers_disable_requested )); then
  container_inventory_prepare
fi
if (( ! hub_only )); then
  install -d -o root -g root -m 0755 /opt/sovagrid-agent
  install -d -o root -g root -m 0755 /opt/sovagrid-agent/sovagrid_agent
  if (( with_containers )); then
    [[ $(stat -c '%U:%G:%a' /opt/sovagrid-agent) == root:root:755 &&
       $(stat -c '%U:%G:%a' /opt/sovagrid-agent/sovagrid_agent) == root:root:755 ]] || die 'collector code directory must be root-owned mode 0755'
  fi
fi

[[ ! -L $deploy_env ]] || die "$deploy_env must not be a symlink"
if [[ ! -f $deploy_env ]]; then
  cat > "$deploy_env" <<'ENV'
SOVAGRID_HUB_DATA_DIR=/var/lib/sovagrid/hub
SOVAGRID_CADDY_DATA_DIR=/var/lib/sovagrid/caddy
ENV
fi
chown root:root "$deploy_env"
chmod 0600 "$deploy_env"
grep -Fxq 'SOVAGRID_HUB_DATA_DIR=/var/lib/sovagrid/hub' "$deploy_env" || die 'unexpected Hub data path in deploy.env'
grep -Fxq 'SOVAGRID_CADDY_DATA_DIR=/var/lib/sovagrid/caddy' "$deploy_env" || die 'unexpected Caddy data path in deploy.env'
SOVAGRID_HUB_DATA_DIR=/var/lib/sovagrid/hub
SOVAGRID_CADDY_DATA_DIR=/var/lib/sovagrid/caddy
export SOVAGRID_HUB_DATA_DIR SOVAGRID_CADDY_DATA_DIR

compose=(docker compose --env-file "$deploy_env" -f "$compose_file")
# Serialize manual installs/feature changes with public HTTPS and GUI updates.
# The pinned GUI updater already owns this lock in its supervising process.
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} != 1 ]]; then
  public_lock=/var/lib/sovagrid/.public-web.lock
  [[ ! -L $public_lock ]] || die 'public Web lock is unsafe'
  if [[ ! -e $public_lock ]]; then
    install -o root -g root -m 0600 /dev/null "$public_lock"
  fi
  exec 8>>"$public_lock"
  [[ -f $public_lock && $(stat -c '%u:%a' "$public_lock") == 0:600 ]] || die 'public Web lock is unsafe'
  flock -x -w 180 8 || die 'another SovaGrid configuration operation is running'
fi
# Bind the image to the verified source only after acquiring the same locks
# that serialize source replacement by an updater. The locks remain held while
# Compose builds and starts the Hub, so its embedded digest describes its code.
SOVAGRID_BUNDLE_MANIFEST_SHA256=
if [[ -e $source_root/sovagrid-bundle.json || -L $source_root/sovagrid-bundle.json ]]; then
  [[ -f $source_root/sovagrid-bundle.json && ! -L $source_root/sovagrid-bundle.json ]] ||
    die 'source bundle manifest is unsafe'
  SOVAGRID_BUNDLE_MANIFEST_SHA256=$(python3 -B -I - "$source_root" "$blueprint_dir/deploy/remote_update_worker.py" <<'PY'
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("sovagrid_verified_source", sys.argv[2])
if spec is None or spec.loader is None:
    raise SystemExit("source manifest verifier is unavailable")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
digest, _ = module.source_manifest(Path(sys.argv[1]), allow_generated=True)
print(digest)
PY
  ) || die 'source bundle manifest could not be verified'
  [[ $SOVAGRID_BUNDLE_MANIFEST_SHA256 =~ ^[0-9a-f]{64}$ ]] ||
    die 'source bundle manifest digest is invalid'
fi
export SOVAGRID_BUNDLE_MANIFEST_SHA256
# A first upgrade supervised by an older updater could still roll back to a
# Hub that ignores explicit denies. Keep writes disabled for that build.
# The proof is embedded in the image, so routine Compose recreates preserve it.
terminal_guarded_build=1
if [[ ${SOVAGRID_PUBLIC_WEB_LOCK_HELD:-0} == 1 && ${SOVAGRID_TERMINAL_POLICY_GUARD:-0} != 1 ]]; then
  terminal_guarded_build=0
fi
if (( web_agent_deferred )); then terminal_guarded_build=0; fi
SOVAGRID_TERMINAL_GUARD_MANIFEST_SHA256=$(python3 -B -I - "$source_root" "$blueprint_dir/deploy/managed_security_state.py" \
  "$SOVAGRID_BUNDLE_MANIFEST_SHA256" "$terminal_guarded_build" <<'PY'
import os
from pathlib import Path
import runpy
import sys

source_name, module, manifest, guarded = sys.argv[1:]
security = runpy.run_path(module)
database = Path(security["DATABASE"])
source = Path(source_name)
if os.path.lexists(database):
    required = security["inspect_database"](database, uid=10001, gid=10001)
    if required and not required <= security["bundle_supports"](source):
        raise SystemExit(1)
print(security["terminal_build_stamp"](source, manifest, guarded_supervisor=guarded == "1"))
PY
) || die 'source cannot safely use the existing Hub security state'
export SOVAGRID_TERMINAL_GUARD_MANIFEST_SHA256

# SOVAGRID_MANAGED_PROMETHEUS_V1
monitoring_runtime="$blueprint_dir/deploy/managed_monitoring.py"
monitoring_state=/var/lib/sovagrid-monitoring
if (( with_prometheus )) || [[ -e $monitoring_state || -L $monitoring_state ]]; then
  [[ $source_root == /opt/sovagrid-src && -n $SOVAGRID_BUNDLE_MANIFEST_SHA256 &&
     -f $monitoring_runtime && ! -L $monitoring_runtime &&
     -f $source_root/sovagrid-hub/sovagrid_hub/managed_monitoring.py ]] ||
    die 'managed Prometheus requires a verified compatible SovaGrid bundle'
fi
managed_monitoring_finish() {
  if (( with_prometheus )); then
    python3 -B -I "$monitoring_runtime" install || die 'managed Prometheus installation needs attention after Hub setup'
    say 'managed Prometheus is active and collecting Hub metrics'
  elif [[ -e $monitoring_state || -L $monitoring_state ]]; then
    python3 -B -I "$monitoring_runtime" reconcile || die 'managed Prometheus could not be reconnected to the Hub'
  fi
}

public_overlay=''
if [[ -e /etc/sovagrid/public-web || -L /etc/sovagrid/public-web ]]; then
  [[ $source_root == /opt/sovagrid-src ]] || die 'public Web updates require the managed /opt/sovagrid-src source tree'
  # The helper validates ownership, generation hashes and full source manifest.
  # Refuse unsafe state instead of silently dropping HTTPS during an update.
  [[ -f $blueprint_dir/deploy/public_web.py && ! -L $blueprint_dir/deploy/public_web.py ]] || die 'public Web support is missing'
  public_overlay=$(python3 -B -I "$blueprint_dir/deploy/public_web.py" compose-overlay) || die 'public Web settings are unsafe; existing containers were not changed'
  if [[ -n $public_overlay ]]; then
    [[ $public_overlay =~ ^/etc/sovagrid/public-web/generations/[0-9a-f]{32}/compose\.yaml$ ]] || die 'unexpected public Web overlay path'
    compose+=(-f "$public_overlay")
  fi
fi
local_overlay=''
if [[ -e /etc/sovagrid/local-web || -L /etc/sovagrid/local-web ]]; then
  [[ $source_root == /opt/sovagrid-src ]] || die 'local Web updates require the managed /opt/sovagrid-src source tree'
  [[ -f $blueprint_dir/deploy/local_web.py && ! -L $blueprint_dir/deploy/local_web.py ]] || die 'local Web support is missing'
  local_overlay=$(python3 -B -I "$blueprint_dir/deploy/local_web.py" compose-overlay) ||
    die 'local Web settings are unsafe; existing containers were not changed'
  if [[ -n $local_overlay ]]; then
    [[ -z $public_overlay ]] || die 'public and local-only Web settings cannot both own the panel route'
    [[ $local_overlay =~ ^/etc/sovagrid/local-web/generations/[0-9a-f]{32}/compose\.yaml$ ]] ||
      die 'unexpected local Web overlay path'
    compose+=(-f "$local_overlay")
  fi
fi
install_backup_broker
if (( ! backup_broker_deferred )); then
  compose+=(-f "$blueprint_dir/deploy/compose.backup.yaml")
fi
if (( ! web_agent_deferred )); then
  compose+=(-f "$blueprint_dir/deploy/compose.web-agent.yaml")
fi
if [[ -f $bot_token ]]; then
  [[ ! -L $bot_token && -s $bot_token ]] || die 'Telegram token file must be nonempty and not a symlink'
  chown root:sovagrid-hub "$bot_token"
  chmod 0640 "$bot_token"
  export SOVAGRID_BOT_TOKEN_FILE="$bot_token"
  compose+=(-f "$telegram_file")
  say 'Telegram bot token found; enabling bot integration'
fi

# The project name is fixed. Refuse to take over another deployment using it.
if [[ ! -f /var/lib/sovagrid/.managed-by-run-sh ]]; then
  if [[ -n $(docker ps -a --filter label=com.docker.compose.project=sovagrid --format '{{.ID}}') ]]; then
    die 'an existing Docker Compose project named sovagrid is present; inspect it before continuing'
  fi
  if ss -H -ltn '( sport = :8766 or sport = :8767 )' | grep -q .; then
    die 'loopback ports 8766 or 8767 are occupied; no containers were changed'
  fi
fi

"${compose[@]}" config --quiet

if [[ ! -f /var/lib/sovagrid/hub/hub.sqlite ]]; then
  if [[ ! -e $admin_password ]]; then
    python3 - "$admin_password" <<'PY'
import os, secrets, sys
path = sys.argv[1]
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(path, flags, 0o600)
try:
    os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(secrets.token_urlsafe(32) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
except Exception:
    os.unlink(path)
    raise
PY
    say "generated a strong Hub admin password in $admin_password (root-only)"
  fi
  [[ -f $admin_password && ! -L $admin_password ]] || die 'admin password must be a regular file, not a symlink'
  [[ $(stat -c '%u:%a' "$admin_password") == 0:600 ]] || die 'admin password must be root-owned, mode 0600'
  python3 - "$source_root/sovagrid-hub" "$admin_password" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from sovagrid_hub.store import Store
password = Path(sys.argv[2]).read_text(encoding="utf-8").rstrip("\n")
Store("/var/lib/sovagrid/hub/hub.sqlite").initialize("admin", password)
PY
  chown -R sovagrid-hub:sovagrid-hub /var/lib/sovagrid/hub
  say 'Hub admin account initialized; its password content was not passed through argv or the environment'
fi

touch /var/lib/sovagrid/.managed-by-run-sh
chmod 0600 /var/lib/sovagrid/.managed-by-run-sh
install_web_agent_service
[[ -f $blueprint_dir/deploy/refresh_build_contexts.py && ! -L $blueprint_dir/deploy/refresh_build_contexts.py ]] || die 'build context metadata helper is missing or a symlink'
python3 "$blueprint_dir/deploy/refresh_build_contexts.py" "$source_root" || die 'build context metadata could not be refreshed'
if [[ -e $monitoring_state || -L $monitoring_state ]]; then
  python3 -B -I "$monitoring_runtime" stop-before-recreate ||
    die 'managed Prometheus could not release the current Hub network'
fi
if (( ssh_gateway_deferred )); then
  say 'building Hub and Web; SSH gateway waits for an updater with three-image rollback'
else
  say 'building and starting SovaGrid Hub, Web and SSH gateway'
fi
# A rebuilt OCI index may change while its image config and Compose service
# inputs stay identical. Replace stopped containers so final image-ID checks
# verify the newly selected build, rather than restarting an older container.
if (( ssh_gateway_deferred )); then
  "${compose[@]}" up -d --build --force-recreate hub web
else
  "${compose[@]}" up -d --build --force-recreate
fi

ca_source=/var/lib/sovagrid/caddy/caddy/pki/authorities/local/root.crt
for (( attempt=0; attempt<30; attempt++ )); do
  [[ -s $ca_source ]] && break
  sleep 1
done
[[ -s $ca_source ]] || die 'Caddy did not generate its local CA; inspect docker compose logs web'
if (( hub_only )); then
  # The existing external Agent may trust /etc/sovagrid/hub-ca.pem. Never
  # replace that CA with the new, independent local Hub's Caddy CA.
  ca_target=/var/lib/sovagrid/local-hub-ca.pem
  [[ ! -L $ca_target ]] || die 'local Hub CA path is unsafe'
  if [[ -e $ca_target ]]; then
    [[ -f $ca_target && $(stat -c '%U:%G:%a' "$ca_target") == root:root:600 ]] || die 'local Hub CA path is unsafe'
  fi
  install -o root -g root -m 0600 "$ca_source" "$ca_target"
else
  ca_target=/etc/sovagrid/hub-ca.pem
  install -o root -g root -m 0644 "$ca_source" "$ca_target"
fi
python3 -B -I - "$ca_target" "$blueprint_dir/deploy/browser_ssh_probe.py" <<'PY'
import runpy, ssl, sys, time
context = ssl.create_default_context(cafile=sys.argv[1])
opener = runpy.run_path(sys.argv[2])['direct_opener'](context)
for url in ('http://127.0.0.1:8766/healthz', 'https://localhost:8767/healthz'):
    for attempt in range(30):
        try:
            with opener.open(url, timeout=5) as response:
                if response.status == 200:
                    break
        except (OSError, ssl.SSLError):
            pass
        if attempt == 29:
            raise SystemExit(f'SovaGrid health check did not become ready: {url}')
        time.sleep(1)
PY
if [[ -n $public_overlay ]]; then
  say 'Hub and Web health checks passed on loopback; existing public HTTPS was preserved'
else
  say 'Hub and Web health checks passed on loopback; no public ports were opened'
fi

if (( ! ssh_gateway_deferred )); then
  gateway_ready=0
  for (( attempt=0; attempt<30; attempt++ )); do
    gateway_ids=$(docker ps --filter label=com.docker.compose.project=sovagrid \
      --filter label=com.docker.compose.service=ssh-gateway --format '{{.ID}}')
    if [[ $gateway_ids =~ ^[0-9a-f]{12,64}$ ]] &&
       [[ $(docker inspect --format '{{.State.Health.Status}}' "$gateway_ids") == healthy ]]; then
      gateway_ready=1
      break
    fi
    sleep 1
  done
  if (( ! gateway_ready )); then
    "${compose[@]}" stop ssh-gateway || true
    die 'SSH gateway health check did not become ready'
  fi
  if (( ! web_agent_deferred )); then
    # Check the actual unprivileged container can reach the restricted host
    # socket. An invalid bearer must be rejected by the host worker itself.
    if ! docker exec "$gateway_ids" node -e '
const net = require("node:net");
const socket = net.createConnection("/run/sovagrid-web-agent/control.sock");
let text = "";
const timer = setTimeout(() => process.exit(1), 5000);
socket.on("error", () => process.exit(1));
socket.on("connect", () => socket.end(JSON.stringify({action:"list",session_token:"invalid",payload:{}})+"\n"));
socket.on("data", part => { text += part; if (text.length > 256) process.exit(1); });
socket.on("end", () => { clearTimeout(timer); try {
  const value = JSON.parse(text);
  process.exit(value.ok === false && value.error === "AUTH_REQUIRED" ? 0 : 1);
} catch { process.exit(1); } });
'; then
      "${compose[@]}" stop ssh-gateway || true
      die 'SSH gateway cannot reach the restricted Web Agent installer socket'
    fi
  fi
  # Container liveness is insufficient: the gateway must reach this host's
  # sshd through the fixed Docker bridge and the Web route must forward it.
  if ! python3 -B -I "$blueprint_dir/deploy/browser_ssh_probe.py"; then
    "${compose[@]}" stop ssh-gateway || true
    die 'SSH gateway cannot verify this host SSH service; check sshd ListenAddress and SOVAGRID_HOST_SSH_PORT'
  fi
  if [[ -n $public_overlay ]]; then
    # SOVAGRID_PUBLIC_SSH_REFRESH_V1
    # The public Caddy site is an immutable, hash-checked generation. A new
    # Web image does not rewrite its old /api route: re-render it under the
    # lock already held by this installer or its supervising updater.
    SOVAGRID_PUBLIC_WEB_LOCK_HELD=1 python3 -B -I "$blueprint_dir/deploy/public_web.py" refresh >/dev/null ||
      die 'public HTTPS could not expose the browser SSH route; the previous site generation was restored'
    say 'public HTTPS now serves and verifies the browser SSH route'
  fi
  if [[ -n $local_overlay ]]; then
    SOVAGRID_PUBLIC_WEB_LOCK_HELD=1 python3 -B -I "$blueprint_dir/deploy/local_web.py" refresh >/dev/null ||
      die 'local panel route could not be refreshed; the previous generation was restored'
    say 'local panel route was verified through loopback without opening public ports'
  fi
  if [[ ! -e $ssh_gateway_marker ]]; then
    gateway_marker_temp=$(mktemp "$ssh_gateway_marker.XXXXXXXX")
    printf '%s\n' "$ssh_gateway_marker_content" >"$gateway_marker_temp"
    chown root:root "$gateway_marker_temp"
    chmod 0600 "$gateway_marker_temp"
    mv -Tf -- "$gateway_marker_temp" "$ssh_gateway_marker"
  fi
  say 'SSH gateway is healthy; password and key entry is available on this host'
fi

for directory in /opt /opt/sovagrid-vpn /opt/sovagrid-vpn/sovagrid_vpn; do
  [[ ! -L $directory ]] || die "$directory must not be a symlink"
done
install -d -o root -g root -m 0755 /opt/sovagrid-vpn/sovagrid_vpn
# Earlier read-only inventory installs kept the package root private. The
# unprivileged broker client now imports public code from this directory.
if [[ $(stat -c '%u:%a' /opt/sovagrid-vpn) == 0:700 ]]; then
  chmod 0755 /opt/sovagrid-vpn
fi
for directory in /opt /opt/sovagrid-vpn /opt/sovagrid-vpn/sovagrid_vpn; do
  [[ $(stat -c '%u:%a' "$directory") == 0:755 ]] || die "$directory must be root-owned mode 0755"
done
for file in "$source_root"/sovagrid-vpn/sovagrid_vpn/*.py; do
  destination="/opt/sovagrid-vpn/sovagrid_vpn/$(basename "$file")"
  temporary=$(mktemp "$destination.XXXXXXXX")
  install -o root -g root -m 0644 "$file" "$temporary"
  mv -Tf -- "$temporary" "$destination"
done
notice_repos=(sovagrid-vpn)
if (( ! hub_only )); then notice_repos+=(sovagrid-agent); fi
for repo in "${notice_repos[@]}"; do
  for notice in LICENSE ATTRIBUTION.md NOTICE; do
    file="$source_root/$repo/$notice"
    [[ -f $file && ! -L $file ]] || die "license notice is missing or a symlink: $repo/$notice"
    destination="/opt/$repo/$notice"
    temporary=$(mktemp "$destination.XXXXXXXX")
    install -o root -g root -m 0644 "$file" "$temporary"
    mv -Tf -- "$temporary" "$destination"
  done
done
if [[ ! -e /etc/sovagrid/.vpn-unit-managed-by-run-sh && ! -L /etc/sovagrid/.vpn-unit-managed-by-run-sh ]]; then
  temporary=$(mktemp /etc/sovagrid/.vpn-unit-marker.XXXXXXXX)
  chown root:root "$temporary"
  chmod 0600 "$temporary"
  installation_sync "$temporary"
  mv -Tn -- "$temporary" /etc/sovagrid/.vpn-unit-managed-by-run-sh
  [[ ! -e $temporary && ! -L $temporary ]] || die 'ownership marker appeared during preparation'
  installation_sync /etc/sovagrid/.vpn-unit-managed-by-run-sh /etc/sovagrid
fi
install -o root -g root -m 0644 "$source_root/sovagrid-vpn/deploy/sovagrid-vpn-status.service" /etc/systemd/system/sovagrid-vpn-status.service
install -o root -g root -m 0644 "$source_root/sovagrid-vpn/deploy/sovagrid-vpn-status.timer" /etc/systemd/system/sovagrid-vpn-status.timer
systemctl daemon-reload
systemctl enable --now sovagrid-vpn-status.timer
systemctl start sovagrid-vpn-status.service
[[ -s /var/lib/sovagrid/vpn/status.json ]] || die 'VPN inventory did not produce a snapshot'
say 'read-only VPN inventory is active; existing VPN containers were not changed'

if (( with_wireguard )); then
  [[ -f $source_root/sovagrid-vpn/deploy/install-wg-quick-apparmor.py ]] || die 'WireGuard AppArmor setup helper is missing'
  for required in sovagrid-vpn-ctl sovagrid-vpn-broker sovagrid-vpn-control.service sovagrid-vpn-control.socket; do
    [[ -f $source_root/sovagrid-vpn/deploy/$required && ! -L $source_root/sovagrid-vpn/deploy/$required ]] || die "VPN control source $required is missing or a symlink"
  done
  /usr/bin/python3 -B -I -c 'import cryptography' >/dev/null 2>&1 || die 'Python cryptography is required for sealed client-profile export'
  if [[ -f /etc/apparmor.d/wg-quick ]]; then
    python3 "$source_root/sovagrid-vpn/deploy/install-wg-quick-apparmor.py"
  fi
  for directory in /var/lib/sovagrid-vpn /etc/wireguard; do
    [[ ! -L $directory ]] || die "$directory must not be a symlink"
    if [[ ! -e $directory ]]; then install -d -o root -g root -m 0700 "$directory"; fi
    [[ -d $directory && $(stat -c '%u' "$directory") == 0 ]] || die "$directory must be a root-owned directory"
    mode=$(stat -c '%a' "$directory")
    (( (8#$mode & 0022) == 0 )) || die "$directory must not be group/world writable"
    if [[ $directory == /var/lib/sovagrid-vpn ]]; then
      (( (8#$mode & 0077) == 0 )) || die 'SovaGrid VPN state must be private (0700)'
    fi
  done
  [[ ! -L /usr/local/libexec ]] || die '/usr/local/libexec must not be a symlink'
  if [[ ! -e /usr/local/libexec ]]; then install -d -o root -g root -m 0755 /usr/local/libexec; fi
  for directory in /usr/local /usr/local/bin /usr/local/libexec; do
    [[ ! -L $directory && $(stat -c '%u:%a' "$directory") == 0:755 ]] || die "$directory must be root-owned mode 0755"
  done
  for item in 'sovagrid-vpn-ctl:/usr/local/bin/sovagrid-vpn-ctl' 'sovagrid-vpn-broker:/usr/local/libexec/sovagrid-vpn-broker'; do
    source_file=${item%%:*}
    destination=${item#*:}
    if [[ -e $destination || -L $destination ]]; then
      [[ ! -L $destination && -f $destination && $(sed -n '2p' "$destination") == '# Managed by SovaGrid run.sh' ]] || die "$destination is not a SovaGrid-managed regular file"
    fi
    temporary=$(mktemp "$destination.XXXXXXXX")
    install -o root -g root -m 0755 "$source_root/sovagrid-vpn/deploy/$source_file" "$temporary"
    mv -Tf -- "$temporary" "$destination"
  done
  systemd-analyze verify "$source_root/sovagrid-vpn/deploy/sovagrid-vpn-control.service" \
    "$source_root/sovagrid-vpn/deploy/sovagrid-vpn-control.socket" || die 'VPN control systemd units are invalid'
  if [[ ! -e /etc/sovagrid/.vpn-control-managed-by-run-sh && ! -L /etc/sovagrid/.vpn-control-managed-by-run-sh ]]; then
    temporary=$(mktemp /etc/sovagrid/.vpn-control-marker.XXXXXXXX)
    chown root:root "$temporary"
    chmod 0600 "$temporary"
    installation_sync "$temporary"
    mv -Tn -- "$temporary" /etc/sovagrid/.vpn-control-managed-by-run-sh
    [[ ! -e $temporary && ! -L $temporary ]] || die 'ownership marker appeared during preparation'
    installation_sync /etc/sovagrid/.vpn-control-managed-by-run-sh /etc/sovagrid
  fi
  for unit in sovagrid-vpn-control.service sovagrid-vpn-control.socket; do
    destination=/etc/systemd/system/$unit
    [[ ! -L $destination ]] || die "$destination must not be a symlink"
    temporary=$(mktemp "$destination.XXXXXXXX")
    install -o root -g root -m 0644 "$source_root/sovagrid-vpn/deploy/$unit" "$temporary"
    mv -Tf -- "$temporary" "$destination"
  done
  systemctl daemon-reload
  systemctl enable --now sovagrid-vpn-control.socket
  systemctl restart sovagrid-vpn-control.service
  systemctl is-active --quiet sovagrid-vpn-control.socket || die 'VPN control socket failed to start'
  systemctl is-active --quiet sovagrid-vpn-control.service || die 'VPN control broker failed to start'
  say 'managed WireGuard control socket is ready; no VPN interface was activated'
fi

if (( hub_only )); then
  for auto_unit in sovagrid-hub-only-update.service sovagrid-hub-only-update.timer; do
    auto_source="$source_root/sovagrid-blueprint/deploy/$auto_unit"
    [[ -f $auto_source && ! -L $auto_source ]] || die "Hub-only update unit $auto_unit is missing or a symlink"
    auto_destination="/etc/systemd/system/$auto_unit"
    [[ ! -L $auto_destination ]] || die "Hub-only update unit $auto_destination must not be a symlink"
    auto_temporary=$(mktemp "$auto_destination.XXXXXXXX")
    if ! install -o root -g root -m 0644 "$auto_source" "$auto_temporary" ||
       ! mv -Tf -- "$auto_temporary" "$auto_destination"; then
      rm -f -- "$auto_temporary"
      die "Hub-only update unit $auto_unit could not be installed"
    fi
  done
  recovery_unit=sovagrid-external-agent-recovery.service
  recovery_source="$source_root/sovagrid-blueprint/deploy/$recovery_unit"
  recovery_destination="/etc/systemd/system/$recovery_unit"
  recovery_marker=/etc/sovagrid/.external-agent-recovery-managed-by-run-sh
  [[ -f $recovery_source && ! -L $recovery_source ]] || die 'external Agent recovery unit is missing or a symlink'
  systemd-analyze verify "$recovery_source" || die 'external Agent recovery unit is invalid'
  if [[ -e $recovery_destination || -L $recovery_destination ]]; then
    [[ -f $recovery_destination && ! -L $recovery_destination &&
       -f $recovery_marker && ! -L $recovery_marker &&
       $(stat -c '%u:%g:%a' "$recovery_marker") == 0:0:600 ]] ||
      die 'external Agent recovery unit is not managed by run.sh'
  fi
  if [[ -e $recovery_marker || -L $recovery_marker ]]; then
    [[ -f $recovery_marker && ! -L $recovery_marker &&
       $(stat -c '%u:%g:%a' "$recovery_marker") == 0:0:600 ]] ||
      die 'external Agent recovery marker is unsafe'
  fi
  recovery_temporary=$(mktemp "$recovery_destination.XXXXXXXX")
  if ! install -o root -g root -m 0644 "$recovery_source" "$recovery_temporary" ||
     ! mv -Tf -- "$recovery_temporary" "$recovery_destination"; then
    rm -f -- "$recovery_temporary"
    die 'external Agent recovery unit could not be installed'
  fi
  install -o root -g root -m 0600 /dev/null "$recovery_marker"
  systemctl daemon-reload
  if (( ! external_apply_deferred )); then
    external_apply_source="$source_root/sovagrid-blueprint/deploy/sovagrid-external-agent-apply@.service"
    systemd-analyze verify "$external_apply_source" || die 'external Agent writer unit is invalid'
    # Publish the ownership marker before the unit. An interrupted first
    # install can then be repaired by a normal repeat of this installer.
    external_apply_marker_temporary=$(mktemp "$external_apply_marker.XXXXXXXX")
    if ! printf 'SOVAGRID_EXTERNAL_AGENT_APPLY_UNIT_V1\n' > "$external_apply_marker_temporary" ||
       ! chown root:root "$external_apply_marker_temporary" ||
       ! chmod 0600 "$external_apply_marker_temporary" ||
       ! mv -Tf -- "$external_apply_marker_temporary" "$external_apply_marker"; then
      rm -f -- "$external_apply_marker_temporary"
      die 'external Agent writer marker could not be installed'
    fi
    [[ -d /var/lib/sovagrid && ! -L /var/lib/sovagrid &&
       $(stat -c '%u' /var/lib/sovagrid) == 0 &&
       -z $(find /var/lib/sovagrid -maxdepth 0 -perm /022 -print -quit) ]] || die 'external Agent writer state parent is unsafe'
    if [[ ! -e $external_apply_ledger && ! -L $external_apply_ledger ]]; then
      install -d -o root -g root -m 0700 "$external_apply_ledger"
    fi
    [[ -d $external_apply_ledger && ! -L $external_apply_ledger &&
       $(stat -c '%U:%G:%a' "$external_apply_ledger") == root:root:700 ]] || die 'external Agent writer ledger is unsafe'
    external_apply_temporary=$(mktemp "$external_apply_unit.XXXXXXXX")
    if ! install -o root -g root -m 0644 "$external_apply_source" "$external_apply_temporary" ||
       ! mv -Tf -- "$external_apply_temporary" "$external_apply_unit"; then
      rm -f -- "$external_apply_temporary"
      die 'external Agent writer unit could not be installed'
    fi
    systemctl daemon-reload
  fi
  install_release_feed_units
  managed_monitoring_finish
  say 'Agent was skipped by --hub-only. Re-run without it to enroll the host.'
  exit 0
fi

agent_config=/etc/sovagrid/agent.json
agent_token=/etc/sovagrid/agent.token
agent_enrollment_receipt=/etc/sovagrid/.agent-enrollment-pending.json
if [[ ( -e $agent_config || -L $agent_config || -e $agent_token || -L $agent_token ) &&
      ! -e $agent_enrollment_receipt && ! -L $agent_enrollment_receipt ]]; then
  [[ -f $agent_config && -f $agent_token && ! -L $agent_config && ! -L $agent_token ]] || die 'Agent config/token is incomplete or a symlink; inspect it manually'
else
  if [[ ! -e $agent_enrollment_receipt && ! -L $agent_enrollment_receipt ]]; then
    [[ -f $admin_password && ! -L $admin_password ]] || die 'existing Hub database needs the current admin password in /etc/sovagrid/admin-password for Agent enrollment'
    [[ $(stat -c '%u:%a' "$admin_password") == 0:600 ]] || die 'admin password must be root-owned, mode 0600'
  fi
  python3 "$blueprint_dir/deploy/enroll_agent.py" \
    --name "$(hostname -s)" \
    --config "$agent_config" \
    --token "$agent_token" \
    --ca /etc/sovagrid/hub-ca.pem \
    --password-file "$admin_password" \
    --gid "$(getent group sovagrid | cut -d: -f3)"
fi

[[ ! -L $agent_config && ! -L $agent_token ]] || die 'Agent config and token must not be symlinks'
chown root:sovagrid "$agent_config" "$agent_token"
chmod 0640 "$agent_config" "$agent_token"
if (( with_terminal )); then
  runuser -u sovagrid-shell -- test ! -r "$agent_token" || die 'PTY shell can read Agent token'
fi

for file in "$source_root"/sovagrid-agent/sovagrid_agent/*.py; do
  install -o root -g root -m 0644 "$file" "/opt/sovagrid-agent/sovagrid_agent/$(basename "$file")"
done
if (( with_containers )); then
  systemd-analyze verify "$source_root/sovagrid-agent/deploy/sovagrid-container-inventory.service" \
    "$source_root/sovagrid-agent/deploy/sovagrid-container-inventory.timer" || die 'container inventory systemd units are invalid'
  for container_unit in sovagrid-container-inventory.service sovagrid-container-inventory.timer; do
    destination=/etc/systemd/system/$container_unit
    [[ ! -L $destination ]] || die "$destination must not be a symlink"
    temporary=$(mktemp "$destination.XXXXXXXX")
    install -o root -g root -m 0644 "$source_root/sovagrid-agent/deploy/$container_unit" "$temporary"
    mv -Tf -- "$temporary" "$destination"
  done
fi
if (( with_terminal )); then
  systemd-analyze verify "$source_root/sovagrid-agent/deploy/sovagrid-terminal-control.service" \
    "$source_root/sovagrid-agent/deploy/sovagrid-terminal-control.socket" || die 'terminal broker systemd units are invalid'
  if [[ ! -e /etc/sovagrid/.terminal-unit-managed-by-run-sh && ! -L /etc/sovagrid/.terminal-unit-managed-by-run-sh ]]; then
    temporary=$(mktemp /etc/sovagrid/.terminal-unit-marker.XXXXXXXX)
    chown root:root "$temporary"
    chmod 0600 "$temporary"
    installation_sync "$temporary"
    mv -Tn -- "$temporary" /etc/sovagrid/.terminal-unit-managed-by-run-sh
    [[ ! -e $temporary && ! -L $temporary ]] || die 'ownership marker appeared during preparation'
    installation_sync /etc/sovagrid/.terminal-unit-managed-by-run-sh /etc/sovagrid
  fi
  for unit in sovagrid-terminal-control.service sovagrid-terminal-control.socket; do
    destination=/etc/systemd/system/$unit
    [[ ! -L $destination ]] || die "$destination must not be a symlink"
    temporary=$(mktemp "$destination.XXXXXXXX")
    install -o root -g root -m 0644 "$source_root/sovagrid-agent/deploy/$unit" "$temporary"
    mv -Tf -- "$temporary" "$destination"
  done
fi
if (( with_journal )); then
  systemd-analyze verify "$source_root/sovagrid-agent/deploy/sovagrid-journal-control.service" \
    "$source_root/sovagrid-agent/deploy/sovagrid-journal-control.socket" || die 'journal broker systemd units are invalid'
  for journal_unit_file in sovagrid-journal-control.service sovagrid-journal-control.socket; do
    destination=/etc/systemd/system/$journal_unit_file
    [[ ! -L $destination ]] || die "$destination must not be a symlink"
    temporary=$(mktemp "$destination.XXXXXXXX")
    install -o root -g root -m 0644 "$source_root/sovagrid-agent/deploy/$journal_unit_file" "$temporary"
    mv -Tf -- "$temporary" "$destination"
  done
  journal_policy=/etc/sovagrid-journal/units.json
  if (( journal_requested )); then
    python3 - "$journal_policy" "$(getent group sovagrid-journal | cut -d: -f3)" "${journal_units[@]}" <<'PY'
import json, os, pathlib, re, stat, sys, tempfile
path = pathlib.Path(sys.argv[1])
gid = int(sys.argv[2])
units = sys.argv[3:]
pattern = re.compile(r"[A-Za-z0-9_.@-]{1,96}\.service\Z")
if not 1 <= len(units) <= 16 or len(set(units)) != len(units) or any(not pattern.fullmatch(unit) for unit in units):
    raise SystemExit("invalid journal unit list")
if path.exists() or path.is_symlink():
    current = path.lstat()
    if not stat.S_ISREG(current.st_mode) or current.st_uid != 0 or current.st_gid != gid or stat.S_IMODE(current.st_mode) != 0o640:
        raise SystemExit("journal policy has unsafe owner, mode or type")
fd, temporary = tempfile.mkstemp(prefix=".units-", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump({"units": units}, stream, separators=(",", ":"))
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chown(temporary, 0, gid)
    os.chmod(temporary, 0o640)
    os.replace(temporary, path)
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY
  else
    [[ -f $journal_policy && ! -L $journal_policy &&
       $(stat -c '%U:%G:%a' "$journal_policy") == root:sovagrid-journal:640 ]] || die 'managed journal policy is missing or unsafe'
  fi
fi
unit=/etc/systemd/system/sovagrid-agent.service
marker=/etc/sovagrid/.agent-unit-managed-by-run-sh
if [[ ! -e $marker && ! -L $marker ]]; then
  temporary=$(mktemp /etc/sovagrid/.agent-unit-marker.XXXXXXXX)
  chown root:root "$temporary"
  chmod 0600 "$temporary"
  installation_sync "$temporary"
  mv -Tn -- "$temporary" "$marker"
  [[ ! -e $temporary && ! -L $temporary ]] || die 'ownership marker appeared during preparation'
  installation_sync "$marker" /etc/sovagrid
fi
install -o root -g root -m 0644 "$source_root/sovagrid-agent/deploy/sovagrid-agent.service" "$unit"
systemctl daemon-reload
if (( with_containers )); then
  systemctl enable --now sovagrid-container-inventory.timer
  systemctl start sovagrid-container-inventory.service
  systemctl is-active --quiet sovagrid-container-inventory.timer || die 'container inventory timer failed to start'
  [[ -f /var/lib/sovagrid-containers/snapshot.json && ! -L /var/lib/sovagrid-containers/snapshot.json &&
     $(stat -c '%U:%G:%a:%h' /var/lib/sovagrid-containers/snapshot.json) == root:sovagrid:640:1 ]] || die 'container inventory snapshot is unsafe'
  runuser -u sovagrid -- /usr/bin/python3 -I - <<'PY' || die 'Agent cannot read the sanitized container snapshot'
import sys
sys.path.insert(0, '/opt/sovagrid-agent')
from sovagrid_agent.containers import read_snapshot
if read_snapshot() is None:
    raise SystemExit('container snapshot unreadable')
PY
  # Ownership intent was published during preparation; only these checks prove activation.
fi
if (( with_terminal )); then
  systemctl enable --now sovagrid-terminal-control.socket
  systemctl restart sovagrid-terminal-control.service
  systemctl is-active --quiet sovagrid-terminal-control.socket || die 'terminal broker socket failed to start'
  systemctl is-active --quiet sovagrid-terminal-control.service || die 'terminal broker failed to start'
fi
if (( with_journal )); then
  systemctl enable --now sovagrid-journal-control.socket
  systemctl try-restart sovagrid-journal-control.service
  systemctl is-active --quiet sovagrid-journal-control.socket || die 'journal broker socket failed to start'
  journal_probe_unit=$(python3 - "$journal_policy" <<'PY'
import json, pathlib, sys
units = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))['units']
if not units:
    raise SystemExit('journal policy has no units')
print(units[0])
PY
)
  runuser -u sovagrid -- /usr/bin/python3 -I - "$journal_probe_unit" <<'PY' || die 'journal broker failed its local read-only probe'
import json, socket, sys
request = json.dumps({'unit': sys.argv[1], 'lines': 1}, separators=(',', ':')).encode() + b'\n'
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(10)
    client.connect('/run/sovagrid-journal/control.sock')
    client.sendall(request)
    response = bytearray()
    while b'\n' not in response and len(response) <= 16384:
        chunk = client.recv(16385 - len(response))
        if not chunk:
            raise SystemExit('journal broker closed without a response')
        response.extend(chunk)
    result = json.loads(response)
    if result.get('state') not in ('succeeded', 'output_limited'):
        raise SystemExit('journal broker did not return an allowed read')
PY
  systemctl is-active --quiet sovagrid-journal-control.service || die 'journal broker failed to start'
  for broad_group in systemd-journal adm; do
    if id -nG sovagrid | tr ' ' '\n' | grep -Fxq "$broad_group"; then
      die "Agent user must not have broad $broad_group access"
    fi
  done
fi
if (( terminal_requested || files_requested || journal_requested || journal_disable_requested )); then
  # Enable Agent polling only after the optional local facilities are ready.
  python3 - "$agent_config" "$terminal_requested" "$files_requested" "$journal_requested" "$journal_disable_requested" "${journal_units[@]}" <<'PY'
import json, os, pathlib, re, sys, tempfile
path = pathlib.Path(sys.argv[1])
value = json.loads(path.read_text(encoding="utf-8"))
if not isinstance(value, dict):
    raise SystemExit("invalid Agent configuration")
if int(sys.argv[2]):
    value["allow_remote_commands"] = True
    value["allow_interactive_terminal"] = True
if int(sys.argv[3]):
    roots = value.get("file_roots", {})
    if not isinstance(roots, dict) or roots.get("workspace", "/var/lib/sovagrid-agent/files") != "/var/lib/sovagrid-agent/files":
        raise SystemExit("file_roots.workspace conflicts with the managed file root")
    roots["workspace"] = "/var/lib/sovagrid-agent/files"
    value["file_roots"] = roots
    value["allow_remote_commands"] = True
    value["allow_file_manager"] = True
if int(sys.argv[4]):
    units = sys.argv[6:]
    pattern = re.compile(r"[A-Za-z0-9_.@-]{1,96}\.service\Z")
    if not 1 <= len(units) <= 16 or len(set(units)) != len(units) or any(not pattern.fullmatch(unit) for unit in units):
        raise SystemExit("invalid journal unit list")
    value["allow_remote_commands"] = True
    value["allow_systemd_journal"] = True
    value["journal_units"] = units
if int(sys.argv[5]):
    value["allow_systemd_journal"] = False
    value["journal_units"] = []
fd, temporary = tempfile.mkstemp(prefix=".agent-features-", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, separators=(",", ":"))
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chown(temporary, 0, path.stat().st_gid)
    os.chmod(temporary, 0o640)
    os.replace(temporary, path)
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY
fi
if (( journal_disable_requested )); then
  systemctl disable --now sovagrid-journal-control.socket || {
    if systemctl is-active --quiet sovagrid-journal-control.socket; then die 'journal broker socket could not be disabled'; fi
  }
  systemctl stop sovagrid-journal-control.service || {
    if systemctl is-active --quiet sovagrid-journal-control.service; then die 'journal broker service could not be stopped'; fi
  }
  if systemctl is-active --quiet sovagrid-journal-control.socket; then die 'journal broker socket remained active'; fi
  if systemctl is-active --quiet sovagrid-journal-control.service; then die 'journal broker service remained active'; fi
  if [[ -d /etc/sovagrid-journal ]]; then
    rm -f -- /etc/sovagrid-journal/units.json
    rmdir -- /etc/sovagrid-journal
  fi
  rm -f -- /etc/systemd/system/sovagrid-journal-control.service /etc/systemd/system/sovagrid-journal-control.socket
  rm -f -- /etc/sovagrid/.journal-managed-by-run-sh
  systemctl daemon-reload
  say 'journal viewer disabled; its policy and socket were removed'
fi
if (( containers_disable_requested )); then
  systemctl disable --now sovagrid-container-inventory.timer || {
    if systemctl is-active --quiet sovagrid-container-inventory.timer; then die 'container inventory timer could not be disabled'; fi
  }
  systemctl stop sovagrid-container-inventory.service || {
    if systemctl is-active --quiet sovagrid-container-inventory.service; then die 'container inventory service could not be stopped'; fi
  }
  rm -f -- /var/lib/sovagrid-containers/snapshot.json
  rmdir -- /var/lib/sovagrid-containers
  rm -f -- /etc/systemd/system/sovagrid-container-inventory.service /etc/systemd/system/sovagrid-container-inventory.timer
  rm -f -- /etc/sovagrid/.containers-managed-by-run-sh
  systemctl daemon-reload
  say 'container inventory disabled; its timer and snapshot were removed'
fi
systemctl enable sovagrid-agent.service
systemctl restart sovagrid-agent.service
systemctl is-active --quiet sovagrid-agent.service || die 'Agent failed to start; inspect journalctl -u sovagrid-agent'
for auto_unit in sovagrid-auto-update.service sovagrid-auto-update.timer; do
  auto_source="$source_root/sovagrid-blueprint/deploy/$auto_unit"
  [[ -f $auto_source && ! -L $auto_source ]] || die "auto-update unit $auto_unit is missing or a symlink"
  install -o root -g root -m 0644 "$auto_source" "/etc/systemd/system/$auto_unit"
done
systemctl daemon-reload
systemctl enable --now sovagrid-auto-update.timer
systemctl is-active --quiet sovagrid-auto-update.timer || die 'auto-update timer failed to start'
install_release_feed_units
managed_monitoring_finish
say 'host Agent is active under the unprivileged sovagrid user'
say 'open the web panel through: ssh -L 8766:127.0.0.1:8766 root@HOST ; then http://127.0.0.1:8766'
