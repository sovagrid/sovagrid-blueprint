# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Resume checked file removal after the Hub and all its Agents have stopped."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Literal, Protocol, TypedDict, cast, overload

import hashlib
import grp
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import stat
import tempfile

if TYPE_CHECKING:
    from deploy import promote_agent_only as promotion
else:
    import promote_agent_only as promotion
if TYPE_CHECKING:
    from deploy import remote_update_worker as installed
else:
    import remote_update_worker as installed

if TYPE_CHECKING:
    from deploy import service_accounts as accounts
else:
    import service_accounts as accounts

STATE = Path('/var/lib/.sovagrid-uninstall-recovery.json')
MOUNTINFO = Path('/proc/self/mountinfo')


class RecoveryError(RuntimeError):
    pass


class PathEntry(TypedDict):
    path: str
    identity: list[int]


class UnitEntry(PathEntry):
    sha256: str


class RetainedEntry(PathEntry):
    destination: str


class _RecoveryRequired(TypedDict):
    version: int
    external: object
    units: list[UnitEntry]
    roots: list[PathEntry]
    retained: list[RetainedEntry]


class TunnelGroup(TypedDict):
    name: str
    gid: int
    pending: bool
    removed: bool


class RecoveryState(_RecoveryRequired, total=False):
    accounts: accounts.RemovalPlan
    tunnel_group: TunnelGroup


class CommandExecutor(Protocol):
    def __call__(self, *argv: str, timeout: int = 60) -> bytes: ...


def require(value: object, message: str) -> None:
    if not value:
        raise RecoveryError(message)


def identity(path: Path) -> list[int]:
    info = path.lstat()
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode]


def entry(path: Path) -> PathEntry:
    return {'path': str(path), 'identity': identity(path)}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(units: Sequence[Path], roots: Sequence[Path], retained: Sequence[Path],
            backups: Path, external: object,
            account_plan: accounts.RemovalPlan | None = None,
            tunnel_group: TunnelGroup | None = None) -> RecoveryState:
    suffix = secrets.token_hex(12)
    moves = [(path, backups.parent.parent / f'sovagrid-workspaces-retained-{suffix}' / path.name)
             for path in retained]
    if os.path.lexists(backups):
        moves.append((backups, backups.parent.parent / f'sovagrid-backups-retained-{suffix}' / backups.name))
    state: RecoveryState = {'version': 1, 'external': external,
             'units': [{**entry(path), 'sha256': digest(path)} for path in units],
             'roots': [entry(path) for path in roots],
             'retained': [{**entry(path), 'destination': str(destination)} for path, destination in moves]}
    if account_plan is not None:
        state['version'] = 2
        state['accounts'] = account_plan
    if tunnel_group is not None:
        state['version'] = 2
        state['tunnel_group'] = tunnel_group
    write_state(state, initial=True)
    return state


def write_state(state: RecoveryState, *, initial: bool = False) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix='.sovagrid-uninstall-', dir=STATE.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(json.dumps(state, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
        if initial:
            require(not os.path.lexists(STATE), 'Уже существует журнал удаления')
        else:
            installed.public_path(str(STATE), private=True, limit=1024 * 1024)
        os.replace(temporary, STATE)
        sync_state_directory()
    finally:
        Path(temporary).unlink(missing_ok=True)


def sync_state_directory() -> None:
    descriptor = os.open(STATE.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_state() -> RecoveryState:
    raw = installed.public_path(str(STATE), private=True, limit=1024 * 1024)
    state = json.loads(raw)
    require(type(state) is dict and (
        state.get('version') == 1 and set(state) == {'version', 'external', 'units', 'roots', 'retained'} or
        state.get('version') == 2 and
        {'version', 'external', 'units', 'roots', 'retained'} < set(state) <=
        {'version', 'external', 'units', 'roots', 'retained', 'accounts', 'tunnel_group'}),
        'Неверный журнал удаления')
    result = cast(RecoveryState, state)
    if 'accounts' in result:
        result['accounts'] = accounts.parse_plan(result['accounts'])
    if 'tunnel_group' in result:
        result['tunnel_group'] = parse_tunnel_group(result['tunnel_group'])
    return result


def parse_tunnel_group(value: object) -> TunnelGroup:
    require(isinstance(value, dict) and set(value) == {'name', 'gid', 'pending', 'removed'},
            'Неверное доказательство группы SSH-туннелей')
    fields = cast(dict[str, object], value)
    require(fields['name'] == 'sovagrid-tunnel' and type(fields['gid']) is int and
            64200 <= fields['gid'] < 65000 and
            type(fields['pending']) is bool and type(fields['removed']) is bool,
            'Неверные параметры группы SSH-туннелей')
    return cast(TunnelGroup, fields)


def check_tunnel_group(record: TunnelGroup) -> None:
    name, gid = record['name'], record['gid']
    actual = accounts.group(name)
    require(not any(entry.pw_gid == gid for entry in pwd.getpwall()),
            'Группу SSH-туннелей использует другой пользователь')
    require(not accounts.group_processes(gid), 'Группу SSH-туннелей ещё использует процесс')
    if actual is None:
        require((record['pending'] or record['removed']) and
                not any(entry.gr_gid == gid for entry in grp.getgrall()),
                'Группа SSH-туннелей исчезла или её GID занят')
    else:
        require(not record['removed'] and actual.gr_gid == gid and not actual.gr_mem and
                [entry.gr_name for entry in grp.getgrall() if entry.gr_gid == gid] == [name],
                'Группа SSH-туннелей изменилась')


def remove_tunnel_group(record: TunnelGroup, execute: CommandExecutor, persist: Callable[[], None]) -> None:
    check_tunnel_group(record)
    if record['removed']:
        return
    if accounts.group(record['name']) is not None:
        record['pending'] = True
        persist()
        execute('groupdel', record['name'])
    require(accounts.group(record['name']) is None and
            not any(entry.gr_gid == record['gid'] for entry in grp.getgrall()),
            'Группа SSH-туннелей не удалена')
    record['removed'] = True
    record['pending'] = False
    persist()


@overload
def existing(record: PathEntry, *, key: Literal['path'] = 'path') -> Path | None: ...


@overload
def existing(record: RetainedEntry, *, key: Literal['destination']) -> Path | None: ...


def existing(record: PathEntry | RetainedEntry, *,
             key: Literal['path', 'destination'] = 'path') -> Path | None:
    path = Path(cast(RetainedEntry, record)['destination'] if key == 'destination' else record['path'])
    require(path.is_absolute() and path != Path('/') and '..' not in path.parts,
            'Небезопасный путь в журнале удаления')
    if not os.path.lexists(path):
        return None
    require(identity(path) == record['identity'], f'Ресурс изменился после остановки Hub: {path}')
    return path


def recheck_external(external: object) -> None:
    if external is not None:
        actual = promotion.capture_external(check_runtime=False)
        require(json.dumps(actual, sort_keys=True) == json.dumps(external, sort_keys=True),
                'Исходный Agent или его SSH-туннель изменились')


def complete(state: RecoveryState, execute: CommandExecutor) -> None:
    recheck_external(state['external'])
    account_plan = state.get('accounts')
    if account_plan is not None:
        accounts.check(account_plan, stopped=True)
    tunnel_group = state.get('tunnel_group')
    if tunnel_group is not None:
        check_tunnel_group(tunnel_group)
    units = []
    for record in state['units']:
        path = existing(record)
        if path is not None:
            require(digest(path) == record['sha256'], f'Служба изменилась: {path}')
            if '@.' not in path.name:
                active = execute('systemctl', 'show', '-P', 'ActiveState', path.name).decode().strip()
                require(active in ('inactive', 'failed'), f'Служба запустилась после остановки Hub: {path.name}')
            units.append(path)
    roots = [path for record in state['roots'] if (path := existing(record)) is not None]
    mounts = [Path(line.split()[4].replace('\\040', ' '))
              for line in MOUNTINFO.read_text().splitlines()]
    retain = [Path(record['path']) for record in state['retained']]
    require(not any(mount.is_relative_to(root) for mount in mounts for root in (*roots, *retain)),
            'Точка монтирования в каталоге SovaGrid появилась после остановки Hub')
    for retained_record in state['retained']:
        origin = existing(retained_record)
        destination = Path(retained_record['destination'])
        if origin is None:
            require(existing(retained_record, key='destination') is not None, 'Сохраняемый каталог исчез')
        else:
            require(not os.path.lexists(destination), f'Путь сохранения уже занят: {destination}')
            destination.parent.mkdir(mode=0o700, exist_ok=True)
            directory = destination.parent.lstat()
            require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid() and
                    stat.S_IMODE(directory.st_mode) == 0o700, 'Небезопасный каталог сохранения')
            origin.rename(destination)
        print(f'Данные сохранены в {destination}')
    if account_plan is not None:
        accounts.cleanup(account_plan, execute, lambda: write_state(state))
    if tunnel_group is not None:
        remove_tunnel_group(tunnel_group, execute, lambda: write_state(state))
    for unit in units:
        unit.unlink()
    execute('systemctl', 'daemon-reload')
    for root in roots:
        if stat.S_ISDIR(root.lstat().st_mode):
            shutil.rmtree(root)
        else:
            root.unlink()
    recheck_external(state['external'])
    if account_plan is not None:
        accounts.cleanup_registry(account_plan)
    STATE.unlink()
    sync_state_directory()
