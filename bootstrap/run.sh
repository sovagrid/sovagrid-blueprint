#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
# One-command, first-server bootstrap. Download exactly one reviewed release;
# the bundled run.sh remains the installer for Docker, systemd and services.
set -Eeuo pipefail
umask 077

release='server-v1.6.2'
archive_sha256='e8481a1924e6dbd92526e50829b81705f13c2098bac9cbba56e8712b50c51bb5'
manifest_sha256='4251c74444d92be1e46627421f25bfd6432d93593202ffa5d242fa1572b9030a'
archive_url="https://github.com/sovagrid/sovagrid-blueprint/releases/download/${release}/SovaGrid-server-source.tar.gz"
source_root='/opt/sovagrid-src'
install_resume_file='/var/lib/sovagrid/.bootstrap-install'
default_path='/sovagrid/monitoring/'
default_root_behavior='untouched'

say() { printf 'SovaGrid: %s\n' "$*"; }
die() { printf 'SovaGrid: %s\n' "$*" >&2; exit 1; }

setup_mode=install
resume_install=0
panel_path=${SOVAGRID_PANEL_PATH:-}
public_address=${SOVAGRID_PUBLIC_ADDRESS:-}
public_address_supplied=0
if [[ ${SOVAGRID_PUBLIC_ADDRESS+x} ]]; then public_address_supplied=1; fi
root_behavior=${SOVAGRID_ROOT_BEHAVIOR:-}
while (( $# )); do
  case $1 in
    --configure-web) setup_mode=configure; shift ;;
    --resume-install) resume_install=1; shift ;;
    --uninstall) setup_mode=uninstall; shift; break ;;
    --public-address|--panel-path|--root-behavior)
      (( $# >= 2 )) || die "для $1 нужно значение"
      case $1 in
        --public-address) public_address=$2; public_address_supplied=1 ;;
        --panel-path) panel_path=$2 ;;
        --root-behavior) root_behavior=$2 ;;
      esac
      shift 2 ;;
    *) die "неизвестный параметр: $1" ;;
  esac
done

[[ $resume_install == 0 || $setup_mode == install ]] || die '--resume-install нельзя совмещать с другой операцией'

# An explicit SSH-only choice must keep address discovery disabled.
if [[ $setup_mode == install && $public_address == '-' ]]; then
  public_address=''
fi

suggest_public_ipv4() {
  command -v python3 >/dev/null 2>&1 && command -v ip >/dev/null 2>&1 || return 0
  python3 -B -I - <<'PY'
# SOVAGRID_BOOTSTRAP_ADDRESS_SUGGESTION_PY
from __future__ import annotations
import ipaddress
import json
import subprocess

def single_public_ipv4(interfaces: object) -> str:
    addresses = set()
    if not isinstance(interfaces, list):
        return ''
    for interface in interfaces:
        if (not isinstance(interface, dict) or
                not isinstance(interface.get('flags'), list) or
                'UP' not in interface['flags'] or
                not isinstance(interface.get('addr_info'), list)):
            continue
        for record in interface['addr_info']:
            if (not isinstance(record, dict) or record.get('family') != 'inet' or
                    record.get('scope') != 'global' or
                    not isinstance(record.get('local'), str)):
                continue
            try:
                address = ipaddress.IPv4Address(record['local'])
            except ipaddress.AddressValueError:
                continue
            if address.is_global and not address.is_multicast:
                addresses.add(str(address))
    return next(iter(addresses)) if len(addresses) == 1 else ''

def discover() -> str:
    try:
        reply = subprocess.run(['ip', '-j', '-4', 'address', 'show', 'scope', 'global'],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=5, check=False)
        if reply.returncode or len(reply.stdout) > 65536:
            return ''
        return single_public_ipv4(json.loads(reply.stdout))
    except (OSError, ValueError, subprocess.SubprocessError):
        return ''

if __name__ == '__main__':
    print(discover())
PY
}

suggest_address_if_interactive() {
  if [[ ${1:-0} == 1 && $setup_mode == install &&
        -z ${SOVAGRID_SETUP_NONINTERACTIVE:-} && $public_address_supplied == 0 ]]; then
    public_address=$(suggest_public_ipv4) || public_address=''
    if [[ -n $public_address ]]; then
      say "Найден публичный IPv4 сетевого интерфейса: $public_address. Enter выберет этот адрес."
    else
      say 'Публичный IPv4 не удалось определить однозначно. Укажите адрес вручную или выберите доступ только через SSH.'
    fi
  fi
}

apply_public_address_answer() {
  case ${1:-} in
    -) public_address='' ;;
    '') ;; # Enter accepts the suggested or explicitly supplied address.
    *) public_address=$1 ;;
  esac
}

bootstrap_installation_guard() {
  local installation_lock=/run/sovagrid-installation.lock
  [[ ! -L $installation_lock ]] || die 'небезопасная общая блокировка установки'
  if [[ ! -e $installation_lock ]]; then
    ( set -o noclobber; : > "$installation_lock" ) 2>/dev/null || die 'небезопасная общая блокировка установки'
  fi
  [[ -f $installation_lock && $(stat -c '%u:%g:%a:%h' "$installation_lock") == 0:0:600:1 ]] || die 'небезопасная общая блокировка установки'
  exec 6>>"$installation_lock"
  [[ $(stat -Lc '%d:%i' /proc/self/fd/6) == "$(stat -c '%d:%i' "$installation_lock")" ]] || die 'небезопасная общая блокировка установки'
  flock -n 6 || die 'другая установка, восстановление или обновление SovaGrid уже выполняется'
  [[ ! -e /var/lib/.sovagrid-host-restore-in-progress && ! -L /var/lib/.sovagrid-host-restore-in-progress ]] || die 'сначала завершите или отмените прерванное восстановление SovaGrid'
}

check_public_address_syntax() {
  [[ -z $public_address || ( ${#public_address} -le 253 &&
     $public_address =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ) ]] ||
    die 'введите публичный IPv4 или домен строчными буквами, без https://, порта и пути'
}

public_setup_retry_hint() {
  [[ -n $public_address ]] || return 0
  local arguments command quoted
  printf -v arguments ' --public-address %q' "$public_address"
  if [[ -n $panel_path ]]; then
    printf -v quoted ' --panel-path %q' "$panel_path"
    arguments+=$quoted
  fi
  if [[ -n $root_behavior ]]; then
    printf -v quoted ' --root-behavior %q' "$root_behavior"
    arguments+=$quoted
  fi
  printf -v command 'curl -fsSL %q | sudo bash -s -- --configure-web%s' \
    "https://github.com/sovagrid/sovagrid-blueprint/releases/download/$release/run.sh" "$arguments"
  say 'Повторить настройку с тем же адресом и путём панели:'
  printf '  bash -o pipefail -c %q\n' "$command"
}

# This root-only record is created only after this bootstrap publishes a new
# verified tree. Existing source paths alone never authorise an install retry.
check_install_resume_parent() {
  local path
  for path in /var /var/lib /var/lib/sovagrid; do
    [[ -d $path && ! -L $path && $(stat -c '%u:%g' "$path") == 0:0 &&
       -z $(find "$path" -maxdepth 0 -perm /022 -print -quit) ]] ||
      die 'небезопасный каталог записи первичной установки'
  done
}

load_install_resume() {
  local format extra descriptor
  [[ -f $install_resume_file && ! -L $install_resume_file &&
     $(stat -c '%u:%g:%a:%h' "$install_resume_file") == 0:0:600:1 &&
     $(stat -c %s "$install_resume_file") -le 1024 ]] ||
    die 'нет безопасной записи прерванной первичной установки; существующая установка не изменена'
  check_install_resume_parent
  exec {descriptor}<"$install_resume_file"
  [[ $(stat -Lc '%d:%i' "/proc/self/fd/$descriptor") == "$(stat -c '%d:%i' "$install_resume_file")" ]] ||
    die 'запись прерванной установки изменилась'
  {
    IFS= read -r format &&
    IFS= read -r resume_release &&
    IFS= read -r resume_archive &&
    IFS= read -r resume_manifest &&
    IFS= read -r resume_identity &&
    IFS= read -r resume_panel_path &&
    IFS= read -r resume_root_behavior &&
    IFS= read -r resume_public_address &&
    IFS= read -r resume_ssh_unit
  } <&"$descriptor" || die 'запись прерванной установки повреждена'
  extra=''
  if IFS= read -r extra <&"$descriptor" || [[ -n $extra ]]; then
    die 'запись прерванной установки повреждена'
  fi
  exec {descriptor}<&-
  [[ $format == sovagrid-bootstrap-v1 && $resume_release =~ ^server-v[0-9][a-zA-Z0-9._-]*$ &&
     $resume_archive =~ ^[0-9a-f]{64}$ && $resume_manifest =~ ^[0-9a-f]{64}$ &&
     $resume_identity =~ ^[0-9]+:[0-9]+$ &&
     ( -z $resume_ssh_unit || $resume_ssh_unit == ssh.service || $resume_ssh_unit == sshd.service ) ]] ||
    die 'запись прерванной установки повреждена'
  [[ -d $source_root && ! -L $source_root &&
     $(stat -c '%d:%i' "$source_root") == "$resume_identity" ]] ||
    die 'исходники не соответствуют прерванной первичной установке; требуется ручная проверка'
}

install_resume_hint() {
  local command
  load_install_resume
  printf -v command 'curl -fsSL %q | sudo bash -s -- --resume-install' \
    "https://github.com/sovagrid/sovagrid-blueprint/releases/download/$resume_release/run.sh"
  say 'После устранения причины сбоя продолжите ту же установку с сохранёнными параметрами:'
  printf '  bash -o pipefail -c %q\n' "$command"
}

save_install_resume() {
  if [[ ! -e ${install_resume_file%/*} && ! -L ${install_resume_file%/*} ]]; then
    install -d -o root -g root -m 0700 "${install_resume_file%/*}"
  fi
  check_install_resume_parent
  ( set -o noclobber
    printf '%s\n' sovagrid-bootstrap-v1 "$release" "$archive_sha256" "$manifest_sha256" \
      "$(stat -c '%d:%i' "$source_root")" "$panel_path" "$root_behavior" "$public_address" "$ssh_unit" \
      > "$install_resume_file"
  ) || die 'не удалось сохранить параметры продолжения установки'
}

configure_web() {
python3 -B -I - "$source_root" "$manifest_sha256" "$public_address" "$panel_path" "$root_behavior" <<'PY'
# SOVAGRID_BOOTSTRAP_WEB_CONFIGURE_PY
from __future__ import annotations
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ROOT_UID = 0
COMPONENTS = {'sovagrid-blueprint', 'sovagrid-hub', 'sovagrid-web', 'sovagrid-agent', 'sovagrid-vpn'}
SHA = re.compile(r'[0-9a-f]{64}\Z')

from typing import Callable, Literal, Protocol, TypedDict, cast, overload
from importlib.machinery import ModuleSpec
from importlib.abc import Loader

class BundleManifest(TypedDict):
    format: int
    components: dict[str, object]
    sha256: dict[str, str]

class WebConfig(TypedDict, total=False):
    mode: str
    address: str
    acme_environment: str
    panel_path: str
    root_behavior: str

class HelperErrorReply(TypedDict):
    message: str

class HelperReply(TypedDict, total=False):
    ok: bool
    enabled: bool
    config: WebConfig | None
    expected_state_sha256: str | None
    source_manifest_sha256: str
    url: str
    error: HelperErrorReply

class HelperRequest(TypedDict, total=False):
    config: WebConfig
    expected_state_sha256: str | None
    source_manifest_sha256: str

class HelperCall(Protocol):
    def __call__(self, helper: str, action: str,
                 value: HelperRequest | None = None) -> HelperReply: ...

def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('повторяющееся поле манифеста')
        value[key] = item
    return value

@overload
def checked(path: Path, directory: Literal[False] = False, limit: int = 8 * 1024 * 1024) -> bytes: ...
@overload
def checked(path: Path, directory: Literal[True], limit: int = 8 * 1024 * 1024) -> None: ...
def checked(path: Path, directory: bool = False, limit: int = 8 * 1024 * 1024) -> bytes | None:
    info = path.lstat()
    if (info.st_uid != ROOT_UID or info.st_mode & 0o022 or
            (not stat.S_ISDIR(info.st_mode) if directory else
             not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit)):
        raise ValueError('небезопасный путь установленных исходников')
    if directory:
        return None
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fingerprint: Callable[[os.stat_result], tuple[int, ...]] = lambda item: (
        item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_size, item.st_nlink,
        item.st_mtime_ns, item.st_ctime_ns)
    if len(raw) > limit or fingerprint(info) != fingerprint(before) or fingerprint(before) != fingerprint(after):
        raise ValueError('исходники изменились при проверке')
    return raw

def verify_source(root: Path, expected: str) -> None:
    checked(root, directory=True)
    raw = checked(root / 'sovagrid-bundle.json', limit=512 * 1024)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('этот run.sh закреплён за другим выпуском SovaGrid; используйте run.sh установленной версии или обновите Hub')
    value: object = json.loads(raw, object_pairs_hook=unique)
    if (not isinstance(value, dict) or set(value) != {'format', 'components', 'sha256'} or
            type(value['format']) is not int or value['format'] != 1 or
            not isinstance(value['components'], dict) or set(value['components']) != COMPONENTS or
            not isinstance(value['sha256'], dict) or
            set(item.name for item in root.iterdir()) != COMPONENTS | {'sovagrid-bundle.json'}):
        raise ValueError('неверный манифест установленных исходников')
    manifest = cast('BundleManifest', value)
    for name, digest in manifest['sha256'].items():
        if (not isinstance(name, str) or len(name) > 240 or
                re.fullmatch(r'[A-Za-z0-9_.@-]+(?:/[A-Za-z0-9_.@-]+)*', name) is None or
                any(part in ('.', '..') for part in name.split('/')) or
                name.split('/')[0] not in COMPONENTS or not isinstance(digest, str) or not SHA.fullmatch(digest)):
            raise ValueError('неверный путь манифеста исходников')
    actual = set()
    for parent, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            checked(Path(parent) / name, directory=True)
        for name in files:
            path = Path(parent) / name
            relative = path.relative_to(root).as_posix()
            if relative == 'sovagrid-bundle.json':
                continue
            payload = checked(path)
            if hashlib.sha256(payload).hexdigest() != manifest['sha256'].get(relative):
                raise ValueError('установленные исходники изменены')
            actual.add(relative)
    if actual != set(manifest['sha256']):
        raise ValueError('набор установленных исходников изменён')

class HelperError(ValueError):
    pass

def helper_call(root: Path, helper: str, action: str, value: HelperRequest | None = None) -> HelperReply:
    raw = None if value is None else (json.dumps(value, separators=(',', ':')) + '\n').encode()
    command = [sys.executable, '-B', '-I', str(root / 'sovagrid-blueprint/deploy' / helper), action]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            output, _ = process.communicate(raw, timeout=480)
        except subprocess.TimeoutExpired as error:
            # A verified helper has a SIGTERM handler that stops its current command and rolls back.
            process.terminate()
            try:
                process.communicate(timeout=180)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
            raise HelperError('истекло время настройки Web; проверьте состояние панели перед повтором') from error
    if len(output) > 8192:
        raise HelperError('слишком большой ответ настройки Web')
    result: object = json.loads(output, object_pairs_hook=unique)
    if process.returncode or not isinstance(result, dict) or result.get('ok') is not True:
        error_reply = cast('dict[str, str]', result.get('error', {}) if isinstance(result, dict) else {})
        raise HelperError(error_reply.get('message', 'настройка Web не завершилась'))
    return cast('HelperReply', result)

def configure(address: str, requested_path: str, requested_root: str, call: HelperCall,
              validate: Callable[[WebConfig], WebConfig]) -> str:
    public_status = call('public_web.py', 'status')
    local_status = call('local_web.py', 'status')
    previous = public_status.get('config') or local_status.get('config') or {}
    panel_path = requested_path or previous.get('panel_path', '/sovagrid/monitoring/')
    root_behavior = requested_root or previous.get('root_behavior', 'untouched')
    try:
        mode = 'ip' if ipaddress.ip_address(address) else 'dns'
    except ValueError:
        mode = 'dns'
    public = bool(address)
    config: WebConfig = ({'mode': mode, 'address': address, 'acme_environment': 'production',
               'panel_path': panel_path, 'root_behavior': root_behavior} if public else
              {'panel_path': panel_path, 'root_behavior': root_behavior})
    if public:
        config = validate(config)  # Reject invalid input before disabling local access.
    helper = 'public_web.py' if public else 'local_web.py'
    released = None
    try:
        if public and local_status.get('enabled'):
            if public_status.get('enabled'):
                raise HelperError('локальный и публичный режимы одновременно активны')
            released = call('local_web.py', 'disable',
                            {'expected_state_sha256': local_status['expected_state_sha256']})
        preview = call(helper, 'preview', {'config': config})
        result = call(helper, 'apply', {'config': config,
                      'expected_state_sha256': preview['expected_state_sha256'],
                      'source_manifest_sha256': preview['source_manifest_sha256']})
    except Exception as error:
        if released is not None:
            try:
                now_public = call('public_web.py', 'status')
                now_local = call('local_web.py', 'status')
                expected = released['expected_state_sha256']
                if (now_public.get('enabled') or now_local.get('enabled') or
                        now_local['expected_state_sha256'] != expected):
                    raise HelperError('настройки изменены другой операцией')
                restore = call('local_web.py', 'preview', {'config': cast(WebConfig, local_status['config'])})
                if restore['expected_state_sha256'] != expected:
                    raise HelperError('настройки изменены другой операцией')
                call('local_web.py', 'apply', {'config': cast(WebConfig, local_status['config']),
                     'expected_state_sha256': expected,
                     'source_manifest_sha256': restore['source_manifest_sha256']})
            except Exception as rollback_error:
                raise HelperError(str(error) + '; восстановление локального пути не подтверждено: ' +
                                  str(rollback_error)) from error
            raise HelperError(str(error) + '; прежний локальный путь восстановлен') from error
        raise
    return (result['url'] if public else 'http://127.0.0.1:8766') + panel_path

def main(argv: list[str]) -> str:
    root_name, expected, address, panel_path, root_behavior = argv
    root = Path(root_name)
    verify_source(root, expected)
    # The file is imported only after every source byte matches the pinned manifest.
    module_path = root / 'sovagrid-blueprint/deploy/public_web.py'
    spec = cast(ModuleSpec, importlib.util.spec_from_file_location('sovagrid_verified_public_web', module_path))
    module = importlib.util.module_from_spec(spec)
    cast(Loader, spec.loader).exec_module(module)
    call: HelperCall = lambda helper, action, value=None: helper_call(root, helper, action, value)
    return configure(address, panel_path, root_behavior, call, module.validate_config)

if __name__ == '__main__':
    try:
        print('SovaGrid: панель: ' + main(sys.argv[1:]))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        print('SovaGrid: настройка адреса не завершилась: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
PY
}

[[ ${EUID} -eq 0 ]] || die 'запустите команду через sudo (права root нужны для установки)'
SOVAGRID_MIN_SYSTEMD='247'
SOVAGRID_MIN_PYTHON='3.10'

bootstrap_python_supported() {
  "$1" -B -I -c 'import sys; minimum=tuple(map(int, sys.argv[1].split("."))); sys.exit(sys.version_info[:2] < minimum)' \
    "$SOVAGRID_MIN_PYTHON"
}

require_bootstrap_capabilities() {
  local tool state version major record
  local -a missing=()
  (( BASH_VERSINFO[0] >= 4 )) || die 'нужен Bash 4 или новее'
  for tool in bash cat chmod cmp curl cut find flock getent grep install mktemp mv rm sha256sum stat systemctl systemd-analyze tar uname; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  (( ${#missing[@]} == 0 )) || die "отсутствуют необходимые инструменты: ${missing[*]}; установите их и повторите команду"
  [[ $(uname -s) == Linux ]] || die 'нужно ядро Linux'
  [[ -d /run/systemd/system ]] || die 'нужен работающий systemd'
  state=$(systemctl is-system-running 2>/dev/null) || true
  [[ $state == running || $state == degraded ]] || die 'нужен работающий systemd (running или degraded)'
  version=$(systemctl show --property=Version --value 2>/dev/null) || die 'не удалось узнать версию работающего systemd'
  [[ $version =~ ^([1-9][0-9]*) ]] || die 'не удалось разобрать версию systemd'
  major=${BASH_REMATCH[1]}
  (( ${#major} <= 4 && 10#$major >= SOVAGRID_MIN_SYSTEMD )) || die "нужен systemd $SOVAGRID_MIN_SYSTEMD или новее"
  [[ -d /proc/self/fd && -r /proc/stat && -r /proc/meminfo && -r /proc/net/dev ]] ||
    die 'нужен Linux procfs с дескрипторами процессов и счётчиками CPU, памяти и сети'
  record=$(getent passwd root) || die 'пользователь root должен быть доступен через getent'
  [[ $record == root:*:0:0:* ]] || die 'для root нужны UID и основной GID 0'
  record=$(getent group root) || die 'группа root должна быть доступна через getent'
  [[ $record == root:*:0:* ]] || die 'для группы root нужен GID 0'
  [[ $(stat -c '%u:%g' /) == 0:0 ]] || die 'нужны Linux stat -c и корень файловой системы с владельцем root'
  if command -v python3 >/dev/null 2>&1; then
    bootstrap_python_supported python3 || die "нужен Python $SOVAGRID_MIN_PYTHON или новее"
  fi
  if [[ -x /usr/bin/python3 ]]; then
    bootstrap_python_supported /usr/bin/python3 || die "в /usr/bin/python3 нужен Python $SOVAGRID_MIN_PYTHON или новее"
  fi
  if ! command -v python3 >/dev/null 2>&1 || [[ ! -x /usr/bin/python3 ]]; then
    [[ $setup_mode == install ]] && command -v apt-get >/dev/null 2>&1 ||
      die "отсутствует Python $SOVAGRID_MIN_PYTHON+ в /usr/bin/python3; установите его вручную и повторите команду"
  fi
}
require_bootstrap_capabilities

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
    # Docker 20.10 supports inspection of the current context without a
    # separate `context show` command or a context-selection mutation.
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null) ||
      die 'cannot inspect the selected Docker context endpoint'
    context_checked=1
  fi
  [[ $context_checked == 0 || $endpoint == unix:///var/run/docker.sock ]] ||
    die 'managed installation requires a Docker context for the local Unix socket'
  unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
  export DOCKER_HOST=unix:///var/run/docker.sock
}
[[ -d /opt && ! -L /opt && $(stat -c %u /opt) == 0 &&
   -z $(find /opt -maxdepth 0 -perm /022 -print -quit) ]] ||
  die 'каталог /opt должен принадлежать root и быть недоступным для записи другим'
download_verified_bundle() {
  local stage=$1 actual_manifest
  say "Скачиваю проверенный выпуск ${release}…"
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 240 --max-filesize 67108864 \
    --output "$stage/source.tar.gz" "$archive_url" || die 'не удалось скачать выпуск по HTTPS'
  [[ -s $stage/source.tar.gz && $(stat -c %s "$stage/source.tar.gz") -le 67108864 ]] ||
    die 'архив пуст или превышает допустимый размер'
  printf '%s  %s\n' "$archive_sha256" "$stage/source.tar.gz" | sha256sum --check --status ||
    die 'SHA-256 архива не совпадает с проверенным выпуском'
  actual_manifest=$(tar -xOzf "$stage/source.tar.gz" sovagrid-bundle.json | sha256sum | cut -d' ' -f1) ||
    die 'манифест пакета повреждён'
  [[ $actual_manifest == "$manifest_sha256" ]] || die 'SHA-256 манифеста не совпадает'

  install -d -o root -g root -m 0755 "$stage/source"
  tar --no-same-owner --same-permissions -xzf "$stage/source.tar.gz" -C "$stage/source" ||
    die 'не удалось распаковать проверенный пакет'
  [[ -f $stage/source/sovagrid-blueprint/run.sh && ! -L $stage/source/sovagrid-blueprint/run.sh ]] ||
    die 'в проверенном пакете нет установщика'
}

# Compare against the freshly SHA-verified archive, including the complete path
# set, without requiring Python: the interrupted package step may not install it.
verify_installed_source() {
  local stage=$1 path relative expected
  find "$source_root" -print0 > "$stage/installed-paths" || die 'не удалось проверить исходники'
  while IFS= read -r -d '' path; do
    relative=${path#"$source_root"}
    expected=$stage/source$relative
    [[ ! -L $path && $(stat -c '%u:%g' "$path") == 0:0 &&
       -z $(find "$path" -maxdepth 0 -perm /022 -print -quit) ]] ||
      die 'небезопасный путь установленных исходников; установка не продолжена'
    if [[ -d $path && -d $expected ]]; then
      continue
    fi
    [[ -f $path && -f $expected && $(stat -c %h "$path") == 1 ]] && cmp -s -- "$path" "$expected" ||
      die 'установленные исходники изменены; установка не продолжена'
  done < "$stage/installed-paths"
  find "$stage/source" -print0 > "$stage/expected-paths" || die 'не удалось проверить пакет'
  while IFS= read -r -d '' path; do
    relative=${path#"$stage/source"}
    [[ -e $source_root$relative ]] || die 'набор установленных исходников изменён; установка не продолжена'
  done < "$stage/expected-paths"
}

if [[ $setup_mode == uninstall ]]; then
  stage=$(mktemp -d /opt/.sovagrid-uninstall.XXXXXXXX) || die 'не удалось создать закрытый временный каталог'
  trap 'rm -rf -- "$stage"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  download_verified_bundle "$stage"
  [[ -f $stage/source/sovagrid-blueprint/deploy/uninstall.py ]] ||
    die 'этот выпуск не содержит удаления управляемого Hub или Agent'
  bash "$stage/source/sovagrid-blueprint/run.sh" --uninstall "$@"
  exit
fi
require_local_docker_target
if [[ $setup_mode == configure ]]; then
  [[ -n $public_address ]] || die 'укажите --public-address ДОМЕН_ИЛИ_IP'
  check_public_address_syntax
  command -v python3 >/dev/null || die 'в установленной системе нет python3'
  [[ -f /var/lib/sovagrid/.managed-by-run-sh && ! -L /var/lib/sovagrid/.managed-by-run-sh &&
     $(stat -c '%u:%g:%a:%h' /var/lib/sovagrid/.managed-by-run-sh) == 0:0:600:1 ]] ||
    die 'нужна установленная управляемая SovaGrid'
  bootstrap_installation_guard
  configure_web || { public_setup_retry_hint; die 'не удалось подтвердить публичный HTTPS'; }
  say 'Публичный HTTPS настроен. Используйте прежние логин и пароль Hub.'
  exit 0
fi
[[ ! -e /var/lib/.sovagrid-uninstall-recovery.json &&
   ! -L /var/lib/.sovagrid-uninstall-recovery.json ]] ||
  die 'завершите прерванное удаление с помощью run.sh --uninstall'
if [[ $resume_install == 1 ]]; then
  load_install_resume
  if [[ $resume_release != "$release" || $resume_archive != "$archive_sha256" ||
        $resume_manifest != "$manifest_sha256" ]]; then
    install_resume_hint
    die 'для продолжения нужен run.sh исходного выпуска'
  fi
  panel_path=$resume_panel_path
  root_behavior=$resume_root_behavior
  public_address=$resume_public_address
else
  if [[ -e $source_root || -L $source_root ]]; then
    if [[ -e $install_resume_file || -L $install_resume_file ]]; then
      install_resume_hint
      die 'первичная установка прервана; используйте показанную команду продолжения'
    fi
    die 'SovaGrid уже установлен; для адреса используйте --configure-web --public-address ДОМЕН_ИЛИ_IP'
  fi
  [[ ! -e /var/lib/sovagrid/.managed-by-run-sh && ! -L /var/lib/sovagrid/.managed-by-run-sh ]] ||
    die 'SovaGrid уже установлен; обновление выполняется через панель или Connect'
  [[ ! -e $install_resume_file && ! -L $install_resume_file ]] ||
    die 'сохранилась запись другой первичной установки; требуется ручная проверка'
fi

# curl | sudo bash leaves stdin connected to the script. Read optional public
# settings from the terminal, never from its script stream or an argv secret.
panel_path=${panel_path:-$default_path}
root_behavior=${root_behavior:-$default_root_behavior}
tty_fd=''
if [[ $resume_install == 0 && -z ${SOVAGRID_SETUP_NONINTERACTIVE:-} ]] &&
   { exec {tty_fd}<>/dev/tty; } 2>/dev/null; then
  say 'Первичная настройка. Enter сохраняет значение в квадратных скобках.'
  printf 'Путь панели [%s]: ' "$panel_path" >&"$tty_fd"
  IFS= read -r answer <&"$tty_fd" || answer=''
  [[ -z $answer ]] || panel_path=$answer
  say 'Адрес веб-панели — ссылка для открытия этой панели с телефона и в браузере через интернет без SSH-туннеля.'
  say 'Введите публичный IPv4 этого Linux-сервера из панели провайдера или домен, указывающий на него.'
  say 'Домен не обязателен. Если используете домен, вы должны управлять его DNS и направить его на этот сервер.'
  say 'Это адрес самой панели; дополнительные серверы подключаются позже по SSH в интерфейсе.'
  say 'Для HTTPS сервер должен принимать входящие TCP-соединения на портах 80 и 443.'
  suggest_address_if_interactive 1
  say 'Введите -, чтобы оставить только SSH-туннель. Enter сохраняет адрес в скобках; без адреса выбирается только SSH.'
  printf 'Адрес веб-панели (IPv4 или свой домен) [%s]: ' "$public_address" >&"$tty_fd"
  IFS= read -r answer <&"$tty_fd" || answer=''
  apply_public_address_answer "$answer"
fi
[[ $panel_path =~ ^/([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?/){1,3}$ &&
   ${#panel_path} -le 96 && $panel_path != /api/* && $panel_path != /healthz/* ]] ||
  die 'путь панели должен иметь вид /sovagrid/monitoring/ (до трёх сегментов)'
[[ $root_behavior == untouched || $root_behavior == panel ||
   $root_behavior == redirect || $root_behavior == not_found ]] ||
  die 'неверное поведение корня сайта'
check_public_address_syntax
if [[ -z $public_address ]]; then
  say 'Выбран доступ только через SSH: публичная ссылка на панель после установки не появится.'
else
  say 'Выбран публичный HTTPS: после проверки сертификата установщик покажет ссылку для телефона и браузера.'
fi

[[ ! -L /run/sovagrid-bootstrap.lock ]] || die 'небезопасный файл блокировки установки'
if [[ ! -e /run/sovagrid-bootstrap.lock ]]; then
  install -o root -g root -m 0600 /dev/null /run/sovagrid-bootstrap.lock
fi
[[ -f /run/sovagrid-bootstrap.lock &&
   $(stat -c '%u:%g:%a:%h' /run/sovagrid-bootstrap.lock) == 0:0:600:1 ]] ||
  die 'небезопасные права файла блокировки установки'
exec 9>>/run/sovagrid-bootstrap.lock
flock -n 9 || die 'другая первичная установка уже выполняется'
bootstrap_installation_guard
if [[ $resume_install == 1 ]]; then
  load_install_resume
else
  [[ ! -e $source_root && ! -L $source_root ]] || die 'исходники появились во время подготовки'
  [[ ! -e $install_resume_file && ! -L $install_resume_file ]] || die 'другая запись установки появилась во время подготовки'
fi
stage=$(mktemp -d /opt/.sovagrid-bootstrap.XXXXXXXX) || die 'не удалось создать закрытый временный каталог'
chmod 0700 "$stage"
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

download_verified_bundle "$stage"
options=(--with-terminal --with-files --with-wireguard --with-containers)
if [[ $resume_install == 1 ]]; then
  load_install_resume
  verify_installed_source "$stage"
  ssh_unit=$resume_ssh_unit
  say 'Продолжаю проверенную первичную установку с прежними параметрами…'
else
  [[ ! -e $source_root && ! -L $source_root ]] || die 'исходники появились во время загрузки'
  mv -Tn -- "$stage/source" "$source_root"
  [[ ! -e $stage/source && ! -L $stage/source && -f $source_root/sovagrid-bundle.json ]] ||
    die 'не удалось безопасно разместить исходники'
  [[ $(sha256sum "$source_root/sovagrid-bundle.json" | cut -d' ' -f1) == "$manifest_sha256" ]] ||
    die 'исходники изменились после распаковки'
  ssh_unit=''
  for candidate in ssh.service sshd.service; do
    if [[ $(systemctl show "$candidate" --property=LoadState --value 2>/dev/null) == loaded ]]; then
      ssh_unit=$candidate
      break
    fi
  done
  save_install_resume
fi
[[ -z $ssh_unit ]] || options+=(--with-journal --journal-unit "$ssh_unit")
say 'Ставлю Hub, Web, Agent и зависимости; включаю терминал, файлы и WireGuard…'
if ! SOVAGRID_INSTALLATION_LOCK_FD=6 bash "$source_root/sovagrid-blueprint/run.sh" "${options[@]}"; then
  install_resume_hint
  die 'установка прервалась; исходники и параметры сохранены, состояние служб не очищено'
fi
rm -- "$install_resume_file"

say 'Вход в Hub: admin. После входа смените начальный пароль в настройках.'
if [[ -n $tty_fd && -r /etc/sovagrid/admin-password ]]; then
  printf 'SovaGrid: начальный пароль (только в этом терминале): ' >&"$tty_fd"
  cat /etc/sovagrid/admin-password >&"$tty_fd"
else
  say 'Начальный пароль хранится в /etc/sovagrid/admin-password (доступен только root).'
fi

# The verified installed helpers own Caddy/Compose state and rollback.
if ! configure_web; then
  public_setup_retry_hint
  die 'Hub установлен. Настройка веб-доступа не завершилась.'
fi

say 'Установка завершена. Дополнительные серверы подключаются из панели или приложения по SSH.'
if [[ -z $public_address ]]; then
  say 'Публичный адрес не указан. UI запущен, но доступен только через SSH-туннель.'
  say 'Чтобы включить публичный HTTPS позже, используйте этот же скрипт с --configure-web --public-address ДОМЕН_ИЛИ_IP.'
  say 'Для автоматического SSH-проброса добавьте этот сервер в Connect или мобильном приложении и выберите открытие панели.'
  say "Для браузера на компьютере: ssh -L 8766:127.0.0.1:8766 SSH_USER@SERVER_ADDRESS; затем откройте http://127.0.0.1:8766${panel_path}"
fi
