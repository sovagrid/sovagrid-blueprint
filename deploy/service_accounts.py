#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Track identities created by run.sh and remove only reviewed service accounts.

A matching legacy name is not ownership. Creation intent precedes each account
command; users additionally carry an installation nonce in their GECOS field.
The uninstall snapshot is self-contained so a stopped Hub can finish its cleanup
without its source tree or the original ownership file.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import stat
import subprocess
import sys
import tempfile
from typing import Literal, Protocol, TypedDict, cast

DIRECTORY = Path('/var/lib/sovagrid-service-accounts')
REGISTRY = DIRECTORY / 'ownership.json'
SHADOW = Path('/etc/shadow')
PROC = Path('/proc')
WORKSPACES = {'sovagrid': Path('/var/lib/sovagrid-agent'),
              'sovagrid-shell': Path('/var/lib/sovagrid-shell')}
SHELL = '/usr/sbin/nologin'


class AccountError(RuntimeError):
    pass


@dataclass(frozen=True)
class Profile:
    name: str
    uid: int | None
    home: str


PROFILES = {
    'hub': Profile('sovagrid-hub', 10001, '/nonexistent'),
    'web': Profile('sovagrid-web', 10002, '/nonexistent'),
    'shell': Profile('sovagrid-shell', 10003, '/nonexistent'),
    'journal': Profile('sovagrid-journal', 10004, '/nonexistent'),
    'agent': Profile('sovagrid', None, '/var/lib/sovagrid-agent'),
    'local': Profile('sovagrid-local', None, '/var/lib/sovagrid-agent-local'),
    'local-shell': Profile('sovagrid-local-shell', None, '/var/lib/sovagrid-local-shell'),
}
GROUP = 'sovagrid-web-agent'
GROUP_GID = 10005
SHARED = frozenset({'sovagrid', 'sovagrid-shell', 'sovagrid-journal'})


class GroupOwner(TypedDict):
    gid: int | None


class UserOwner(TypedDict):
    uid: int | None
    gid: int
    home: str
    comment: str


class Ownership(TypedDict):
    version: int
    nonce: str
    users: dict[str, UserOwner]
    groups: dict[str, GroupOwner]


class GroupView(TypedDict):
    name: str
    gid: int
    members: list[str]


class UserView(TypedDict):
    name: str
    uid: int
    gid: int
    home: str
    shell: str
    comment: str
    shadow_sha256: str
    locked: bool
    supplementary: list[GroupView]


class UserRemoval(UserView):
    source: Literal['created', 'legacy']


class GroupRemoval(GroupView):
    source: Literal['created', 'legacy']


class Preserved(TypedDict):
    name: str
    reason: str


class RemovalPlan(TypedDict):
    version: int
    registry_sha256: str | None
    ownership: Ownership | None
    users: list[UserRemoval]
    groups: list[GroupRemoval]
    preserved: list[Preserved]
    removed_users: list[str]
    removed_groups: list[str]
    pending_user: str | None
    pending_group: str | None


class Executor(Protocol):
    def __call__(self, *argv: str, timeout: int = 60) -> bytes: ...


def need(condition: object, message: str) -> None:
    if not condition:
        raise AccountError(message)


def execute(*argv: str, timeout: int = 60) -> bytes:
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout).stdout


def user(name: str) -> pwd.struct_passwd | None:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def group(name: str) -> grp.struct_group | None:
    try:
        return grp.getgrnam(name)
    except KeyError:
        return None


def group_view(entry: grp.struct_group) -> GroupView:
    return {'name': entry.gr_name, 'gid': entry.gr_gid, 'members': sorted(entry.gr_mem)}


def shadow(name: str) -> tuple[str, bool]:
    info = SHADOW.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o007,
         'Небезопасный файл shadow')
    lines = [line for line in SHADOW.read_text().splitlines() if line.partition(':')[0] == name]
    need(len(lines) == 1, f'Нет однозначной записи shadow: {name}')
    fields = lines[0].split(':')
    need(len(fields) == 9, f'Неверная запись shadow: {name}')
    return hashlib.sha256(lines[0].encode()).hexdigest(), fields[1].startswith(('!', '*'))


def user_view(entry: pwd.struct_passwd) -> UserView:
    digest, locked = shadow(entry.pw_name)
    return {'name': entry.pw_name, 'uid': entry.pw_uid, 'gid': entry.pw_gid,
            'home': entry.pw_dir, 'shell': entry.pw_shell, 'comment': entry.pw_gecos,
            'shadow_sha256': digest, 'locked': locked,
            'supplementary': sorted((group_view(item) for item in grp.getgrall()
                                     if entry.pw_name in item.gr_mem and item.gr_gid != entry.pw_gid),
                                    key=lambda item: item['name'])}


def private_directory(*, create: bool) -> bool:
    if not os.path.lexists(DIRECTORY):
        if not create:
            return False
        DIRECTORY.mkdir(mode=0o700)
    info = DIRECTORY.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
         'Небезопасный каталог владельцев служебных аккаунтов')
    return True


def raw_registry() -> bytes | None:
    if not private_directory(create=False) or not os.path.lexists(REGISTRY):
        return None
    descriptor = os.open(REGISTRY, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 1024 * 1024,
             'Небезопасный журнал владельцев аккаунтов')
        return os.read(descriptor, 1024 * 1024 + 1)
    finally:
        os.close(descriptor)


def parse_ownership(raw: bytes) -> Ownership:
    value: object = json.loads(raw)
    need(isinstance(value, dict) and set(value) == {'version', 'nonce', 'users', 'groups'},
         'Неверный журнал владельцев аккаунтов')
    record = cast(dict[str, object], value)
    need(record['version'] == 1 and isinstance(record['nonce'], str) and
         len(record['nonce']) == 32 and all(c in '0123456789abcdef' for c in record['nonce']),
         'Неверный идентификатор установки')
    nonce = cast(str, record['nonce'])
    need(isinstance(record['users'], dict) and isinstance(record['groups'], dict), 'Неверные аккаунты')
    users: dict[str, UserOwner] = {}
    groups: dict[str, GroupOwner] = {}
    catalog = {profile.name: profile for profile in PROFILES.values()}
    for name, item in cast(dict[str, object], record['groups']).items():
        need(name in {*catalog, GROUP} and isinstance(item, dict) and set(item) == {'gid'},
             'Неверная группа владельца')
        gid = cast(dict[str, object], item)['gid']
        need(gid is None or type(gid) is int and gid > 0, 'Неверный GID владельца')
        groups[name] = {'gid': cast(int | None, gid)}
    for name, item in cast(dict[str, object], record['users']).items():
        need(name in catalog and isinstance(item, dict) and
             set(item) == {'uid', 'gid', 'home', 'comment'}, 'Неверный пользователь владельца')
        fields = cast(dict[str, object], item)
        profile = catalog[name]
        uid, gid = fields['uid'], fields['gid']
        need((uid is None or type(uid) is int and uid > 0) and type(gid) is int and gid > 0 and
             fields['home'] == profile.home and fields['comment'] == f'SovaGrid {nonce} {name}' and
             (profile.uid is None or uid in (None, profile.uid)), 'Неверное доказательство создания')
        users[name] = {'uid': cast(int | None, uid), 'gid': cast(int, gid),
                       'home': profile.home, 'comment': cast(str, fields['comment'])}
    return {'version': 1, 'nonce': nonce, 'users': users, 'groups': groups}


def load() -> Ownership:
    raw = raw_registry()
    return parse_ownership(raw) if raw is not None else {
        'version': 1, 'nonce': secrets.token_hex(16), 'users': {}, 'groups': {}}


def sync_directory() -> None:
    descriptor = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def save(record: Ownership) -> None:
    private_directory(create=True)
    descriptor, temporary = tempfile.mkstemp(prefix='.ownership-', dir=DIRECTORY)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(json.dumps(record, sort_keys=True).encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, REGISTRY)
        sync_directory()
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def ownership_lock() -> Iterator[None]:
    private_directory(create=True)
    descriptor = os.open(DIRECTORY / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600, 'Небезопасная блокировка аккаунтов')
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def ensure_primary(record: Ownership, name: str, gid: int | None) -> grp.struct_group:
    existing = group(name)
    proof = record['groups'].get(name)
    if existing is not None:
        need(gid is None or existing.gr_gid == gid, f'Конфликт GID: {name}')
        if proof is not None:
            need(proof['gid'] is not None and proof['gid'] == existing.gr_gid,
                 f'Незавершённое или изменённое создание группы {name}; проверьте журнал')
        return existing
    need(proof is None, f'Созданная группа исчезла: {name}')
    if gid is not None:
        need(not any(item.gr_gid == gid for item in grp.getgrall()), f'GID {gid} уже занят')
    record['groups'][name] = {'gid': None}
    save(record)
    execute('groupadd', '--system', *(('--gid', str(gid)) if gid is not None else ()), name)
    created = group(name)
    need(created is not None and (gid is None or created.gr_gid == gid), f'Группа не создана: {name}')
    assert created is not None
    record['groups'][name]['gid'] = created.gr_gid
    save(record)
    return created


def ensure_profile(profile: Profile) -> None:
    need(os.geteuid() == 0, 'Создание аккаунтов требует root')
    with ownership_lock():
        record = load()
        primary = ensure_primary(record, profile.name, profile.uid)
        if profile.name in {'sovagrid-local', 'sovagrid-local-shell'}:
            need(not primary.gr_mem, f'Служебная группа содержит участников: {profile.name}')
        existing = user(profile.name)
        proof = record['users'].get(profile.name)
        if existing is not None:
            need(existing.pw_uid != 0 and existing.pw_gid == primary.gr_gid and
                 (profile.uid is None or existing.pw_uid == profile.uid),
                 f'Конфликт служебного пользователя: {profile.name}')
            if profile.name in {'sovagrid-local', 'sovagrid-local-shell'}:
                need(existing.pw_dir == profile.home and existing.pw_shell == SHELL and
                     os.getgrouplist(profile.name, primary.gr_gid) == [primary.gr_gid],
                     f'Неизолированный локальный аккаунт: {profile.name}')
            if proof is not None:
                need(existing.pw_gecos == proof['comment'] and existing.pw_dir == proof['home'] and
                     existing.pw_shell == SHELL and existing.pw_gid == proof['gid'] and
                     (proof['uid'] is None or existing.pw_uid == proof['uid']),
                     f'Созданный аккаунт изменился: {profile.name}')
                proof['uid'] = existing.pw_uid
                save(record)
            else:
                print(f'SovaGrid: существующий {profile.name} сохранит своего владельца; '
                      'автоматическое удаление не назначено')
            return
        need(proof is None, f'Созданный аккаунт исчез: {profile.name}')
        if profile.uid is not None:
            need(not any(item.pw_uid == profile.uid for item in pwd.getpwall()),
                 f'UID {profile.uid} уже занят')
        comment = f'SovaGrid {record["nonce"]} {profile.name}'
        record['users'][profile.name] = {'uid': None, 'gid': primary.gr_gid,
                                        'home': profile.home, 'comment': comment}
        save(record)
        execute('useradd', '--system', *(('--uid', str(profile.uid)) if profile.uid is not None else ()),
                '--gid', str(primary.gr_gid), '--home-dir', profile.home,
                '--shell', SHELL, '--comment', comment, profile.name)
        created = user(profile.name)
        need(created is not None and created.pw_gecos == comment and created.pw_gid == primary.gr_gid and
             created.pw_shell == SHELL and created.pw_dir == profile.home and
             (profile.uid is None or created.pw_uid == profile.uid), f'Аккаунт не создан: {profile.name}')
        assert created is not None
        record['users'][profile.name]['uid'] = created.pw_uid
        save(record)


def ensure_fixed(role: str) -> None:
    need(role in {'hub', 'web', 'shell', 'journal'}, 'Неизвестная роль аккаунта')
    ensure_profile(PROFILES[role])


def ensure_dynamic(role: str) -> None:
    need(role in {'agent', 'local', 'local-shell'}, 'Неизвестная динамическая роль')
    ensure_profile(PROFILES[role])


def ensure_agent() -> None:
    ensure_dynamic('agent')


def ensure_group() -> None:
    need(os.geteuid() == 0, 'Создание группы требует root')
    with ownership_lock():
        ensure_primary(load(), GROUP, GROUP_GID)


def isolated(view: UserView, profile: Profile) -> bool:
    return (view['uid'] > 0 and view['gid'] > 0 and view['locked'] and view['home'] == profile.home and
            view['shell'] == SHELL and (profile.uid is None or view['uid'] == view['gid'] == profile.uid)
            and all(item['name'] == 'systemd-journal' and profile.name == 'sovagrid-journal'
                    for item in view['supplementary']) and
            [item.pw_name for item in pwd.getpwall() if item.pw_uid == view['uid']] == [profile.name])


def review(*, shared_agent: bool = False, remove_legacy: bool = False) -> RemovalPlan:
    raw = raw_registry()
    record = parse_ownership(raw) if raw is not None else None
    plan: RemovalPlan = {'version': 1, 'registry_sha256': hashlib.sha256(raw).hexdigest() if raw else None, 'ownership': record,
                         'users': [], 'groups': [], 'preserved': [], 'removed_users': [],
                         'removed_groups': [], 'pending_user': None, 'pending_group': None}
    group_sources: dict[str, Literal['created', 'legacy']] = {}
    for profile in PROFILES.values():
        entry = user(profile.name)
        if entry is None:
            continue
        reason = ''
        proof = record['users'].get(profile.name) if record is not None else None
        primary_proof = record['groups'].get(profile.name) if record is not None else None
        if shared_agent and profile.name in SHARED:
            plan['preserved'].append({'name': profile.name, 'reason': 'нужен исходному независимому Agent'})
            continue
        if proof is None and not remove_legacy:
            plan['preserved'].append({'name': profile.name,
                                      'reason': 'нет доказательства создания; старый или существовавший аккаунт'})
            continue
        try:
            view = user_view(entry)
        except (AccountError, OSError):
            plan['preserved'].append({'name': profile.name,
                                      'reason': 'нельзя подтвердить локальную заблокированную запись shadow'})
            continue
        primary = group(profile.name)
        source: Literal['created', 'legacy'] = 'created' if proof is not None else 'legacy'
        if not isolated(view, profile) or primary is None or primary.gr_gid != entry.pw_gid:
            reason = 'параметры не соответствуют изолированному служебному аккаунту'
        elif proof is not None and (proof != {'uid': entry.pw_uid, 'gid': entry.pw_gid,
                                                  'home': entry.pw_dir, 'comment': entry.pw_gecos}):
            reason = 'изменилось доказательство создания аккаунта'
        elif proof is not None and (primary_proof is None or primary_proof['gid'] != entry.pw_gid):
            reason = 'основная группа не принадлежит установщику; userdel может удалить её'
        elif any(item.pw_name != profile.name and item.pw_gid == entry.pw_gid for item in pwd.getpwall()):
            reason = 'основную группу использует другой пользователь'
        elif primary is not None and set(primary.gr_mem) - {profile.name}:
            reason = 'основная группа содержит других пользователей'
        if reason:
            plan['preserved'].append({'name': profile.name, 'reason': reason})
        else:
            plan['users'].append({**view, 'source': source})
            group_sources[profile.name] = source
    catalog_groups = {profile.name for profile in PROFILES.values()} | {GROUP}
    removable_users = {item['name'] for item in plan['users']}
    for name in sorted(catalog_groups):
        entry_group = group(name)
        if entry_group is None:
            continue
        proof_group = record['groups'].get(name) if record is not None else None
        source_group = group_sources.get(name)
        if source_group is None and proof_group is not None and proof_group['gid'] == entry_group.gr_gid:
            source_group = 'created'
        expected_gid = GROUP_GID if name == GROUP else next(
            profile.uid for profile in PROFILES.values() if profile.name == name)
        if source_group is None and remove_legacy and expected_gid is not None and entry_group.gr_gid == expected_gid:
            source_group = 'legacy'
        in_use = ({item.pw_name for item in pwd.getpwall() if item.pw_gid == entry_group.gr_gid} |
                  set(entry_group.gr_mem)) - removable_users
        aliases = [item.gr_name for item in grp.getgrall() if item.gr_gid == entry_group.gr_gid]
        if source_group is not None and not in_use and aliases == [name] and not (shared_agent and name in SHARED):
            plan['groups'].append({**group_view(entry_group), 'source': source_group})
        elif not any(item['name'] == name for item in plan['preserved']):
            plan['preserved'].append({'name': name, 'reason': 'группа не принадлежит установке или используется'})
    return plan


def parse_plan(value: object) -> RemovalPlan:
    """Validate the self-contained privileged cleanup journal after JSON decode."""
    keys = {'version', 'registry_sha256', 'ownership', 'users', 'groups', 'preserved',
            'removed_users', 'removed_groups', 'pending_user', 'pending_group'}
    need(isinstance(value, dict) and set(value) == keys, 'Неверный план удаления аккаунтов')
    fields = cast(dict[str, object], value)
    need(fields['version'] == 1, 'Неверная версия плана аккаунтов')
    digest = fields['registry_sha256']
    need(digest is None or isinstance(digest, str) and len(digest) == 64 and
         all(char in '0123456789abcdef' for char in digest), 'Неверный отпечаток журнала аккаунтов')
    ownership = (parse_ownership(json.dumps(fields['ownership']).encode())
                 if fields['ownership'] is not None else None)
    need((ownership is None) == (digest is None), 'Неполное доказательство владельца аккаунтов')
    catalog = {profile.name: profile for profile in PROFILES.values()}

    def group_fields(item: object) -> GroupView:
        need(isinstance(item, dict), 'Неверная запись группы')
        data = cast(dict[str, object], item)
        need(set(data) == {'name', 'gid', 'members'} and isinstance(data['name'], str) and
             type(data['gid']) is int and data['gid'] > 0 and
             isinstance(data['members'], list) and all(isinstance(name, str) for name in data['members']),
             'Неверные поля группы')
        return cast(GroupView, data)

    need(isinstance(fields['users'], list) and isinstance(fields['groups'], list) and
         isinstance(fields['preserved'], list), 'Неверные списки аккаунтов')
    users: list[UserRemoval] = []
    groups: list[GroupRemoval] = []
    for item in cast(list[object], fields['users']):
        need(isinstance(item, dict), 'Неверная запись пользователя')
        data = cast(dict[str, object], item)
        need(set(data) == {'name', 'uid', 'gid', 'home', 'shell', 'comment', 'shadow_sha256',
                           'locked', 'supplementary', 'source'} and
             isinstance(data['name'], str) and data['name'] in catalog and
             all(type(data[key]) is int and cast(int, data[key]) > 0 for key in ('uid', 'gid')) and
             all(isinstance(data[key], str) for key in ('home', 'shell', 'comment', 'shadow_sha256')) and
             data['source'] in ('created', 'legacy') and data['locked'] is True and
             isinstance(data['supplementary'], list), 'Неверные поля пользователя')
        profile = catalog[cast(str, data['name'])]
        need(data['home'] == profile.home and data['shell'] == SHELL and
             (profile.uid is None or data['uid'] == data['gid'] == profile.uid) and
             len(cast(str, data['shadow_sha256'])) == 64 and
             all(char in '0123456789abcdef' for char in cast(str, data['shadow_sha256'])),
             'Неверный профиль удаляемого аккаунта')
        supplementary = [group_fields(entry) for entry in cast(list[object], data['supplementary'])]
        need(all(entry['name'] == 'systemd-journal' and profile.name == 'sovagrid-journal'
                 for entry in supplementary), 'Посторонние группы аккаунта')
        if data['source'] == 'created':
            need(ownership is not None and ownership['users'].get(profile.name) == {
                'uid': data['uid'], 'gid': data['gid'], 'home': data['home'], 'comment': data['comment']}
                 and ownership['groups'].get(profile.name) == {'gid': data['gid']},
                 'Нет доказательства создания удаляемого аккаунта')
        users.append(cast(UserRemoval, data))
    for item in cast(list[object], fields['groups']):
        need(isinstance(item, dict), 'Неверная запись удаляемой группы')
        data = cast(dict[str, object], item)
        need(set(data) == {'name', 'gid', 'members', 'source'} and data['source'] in ('created', 'legacy'),
             'Неверные поля удаляемой группы')
        view = group_fields({key: val for key, val in data.items() if key != 'source'})
        need(view['name'] in {*catalog, GROUP} and
             set(view['members']) <= {entry['name'] for entry in users}, 'Посторонняя группа в плане')
        if data['source'] == 'legacy':
            expected_gid = GROUP_GID if view['name'] == GROUP else catalog[view['name']].uid
            paired = next((entry for entry in users if entry['name'] == view['name']), None)
            need((expected_gid is not None and expected_gid == view['gid']) or
                 (paired is not None and paired['gid'] == view['gid']), 'Неверная старая группа')
        if data['source'] == 'created':
            need(ownership is not None and ownership['groups'].get(view['name']) == {'gid': view['gid']},
                 'Нет доказательства создания группы')
        groups.append(cast(GroupRemoval, data))
    names = {entry['name'] for entry in users}
    group_names = {entry['name'] for entry in groups}
    need(len(names) == len(users) and len({entry['uid'] for entry in users}) == len(users) and
         len(group_names) == len(groups) and len({entry['gid'] for entry in groups}) == len(groups),
         'Повторяющиеся удаляемые аккаунты')
    for key, allowed in (('removed_users', names), ('removed_groups', group_names)):
        done = fields[key]
        need(isinstance(done, list) and all(isinstance(name, str) and name in allowed for name in done)
             and len(done) == len(set(cast(list[str], done))), 'Неверный прогресс удаления аккаунтов')
    need((fields['pending_user'] is None or fields['pending_user'] in names) and
         (fields['pending_group'] is None or fields['pending_group'] in group_names),
         'Неверное намерение удаления аккаунта')
    for item in cast(list[object], fields['preserved']):
        need(isinstance(item, dict) and set(item) == {'name', 'reason'} and
             all(isinstance(val, str) for val in item.values()), 'Неверная сохранённая запись')
    return cast(RemovalPlan, fields)


def display(plan: RemovalPlan) -> None:
    for item in plan['users']:
        legacy = ' (старый аккаунт: явное разрешение администратора)' if item['source'] == 'legacy' else ''
        print(f'Удаляемый аккаунт: {item["name"]} UID={item["uid"]} GID={item["gid"]}{legacy}')
    for item_group in plan['groups']:
        print(f'Удаляемая группа: {item_group["name"]} GID={item_group["gid"]}')
    for kept in plan['preserved']:
        print(f'Сохраняется {kept["name"]}: {kept["reason"]}.')


def process_ids(*, uid: int | None = None, gid: int | None = None) -> list[int]:
    found = []
    for path in PROC.iterdir():
        if not path.name.isdecimal():
            continue
        try:
            raw = (path / 'status').read_text()
        except FileNotFoundError:
            continue
        fields = {line.partition(':')[0]: line.partition(':')[2].split()
                  for line in raw.splitlines() if ':' in line}
        key = 'Uid' if uid is not None else 'Gid'
        slots = fields.get(key, [])
        need(len(slots) == 4 and all(value.isdecimal() for value in slots),
             f'Не удалось проверить {key} процесса {path.name}')
        ids = list(map(int, slots))
        if gid is not None:
            supplementary = fields.get('Groups')
            need(supplementary is not None and all(value.isdecimal() for value in supplementary),
                 f'Не удалось проверить группы процесса {path.name}')
            ids.extend(map(int, cast(list[str], supplementary)))
        if (uid if uid is not None else gid) in ids:
            found.append(int(path.name))
    return found


def processes(uid: int) -> list[int]:
    return process_ids(uid=uid)


def group_processes(gid: int) -> list[int]:
    return process_ids(gid=gid)


def check(plan: RemovalPlan, *, stopped: bool = False) -> None:
    if (len(plan['removed_users']) != len(plan['users']) or
            len(plan['removed_groups']) != len(plan['groups'])):
        raw = raw_registry()
        actual_digest = hashlib.sha256(raw).hexdigest() if raw is not None else None
        need(actual_digest == plan['registry_sha256'], 'Журнал аккаунтов изменился')
    removed = set(plan['removed_users'])
    for item in plan['users']:
        name = item['name']
        actual = user(name)
        if name in removed or name == plan['pending_user'] and actual is None:
            need(actual is None and not any(entry.pw_uid == item['uid'] for entry in pwd.getpwall()),
                 f'Удалённый UID снова занят: {name}')
            removed.add(name)
            continue
        need(actual is not None and user_view(actual) == {key: value for key, value in item.items()
                                                        if key != 'source'}, f'Аккаунт изменился: {name}')
        need([entry.pw_name for entry in pwd.getpwall() if entry.pw_uid == item['uid']] == [name],
             f'UID аккаунта используется другим именем: {name}')
        if stopped:
            need(not processes(item['uid']), f'Аккаунт ещё используется процессами: {name}')
    for item_group in plan['groups']:
        name = item_group['name']
        actual_group = group(name)
        # userdel may remove its matching private primary group itself.
        paired = name in removed and any(entry['name'] == name for entry in plan['users'])
        if name in plan['removed_groups'] or name == plan['pending_group'] and actual_group is None or paired and actual_group is None:
            need(actual_group is None and not any(entry.gr_gid == item_group['gid'] for entry in grp.getgrall()),
                 f'Удалённый GID снова занят: {name}')
            continue
        expected: GroupView = {'name': name, 'gid': item_group['gid'],
                               'members': [member for member in item_group['members'] if member not in removed]}
        need(actual_group is not None and group_view(actual_group) == expected and
             [entry.gr_name for entry in grp.getgrall() if entry.gr_gid == item_group['gid']] == [name],
             f'Группа изменилась: {name}')
        if stopped:
            need(not group_processes(item_group['gid']), f'Группа ещё используется процессами: {name}')
        need(not any(entry.pw_gid == item_group['gid'] and entry.pw_name not in
                     {value['name'] for value in plan['users']} for entry in pwd.getpwall()),
             f'Группу использует другой пользователь: {name}')


def retained_paths(plan: RemovalPlan) -> tuple[Path, ...]:
    # Local Hub-only workspaces are already listed by HubOnly.retained_paths.
    result = []
    for item in plan['users']:
        path = WORKSPACES.get(item['name'])
        if path is not None and os.path.lexists(path):
            info = path.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, item['uid']) and
                 stat.S_IMODE(info.st_mode) == 0o700, f'Небезопасный сохраняемый каталог: {path}')
            result.append(path)
    return tuple(result)


def cleanup(plan: RemovalPlan, execute_command: Executor, persist: Callable[[], None]) -> None:
    check(plan, stopped=True)
    for item in plan['users']:
        name = item['name']
        if name in plan['removed_users']:
            continue
        if user(name) is not None:
            check(plan, stopped=True)
            plan['pending_user'] = name
            persist()
            execute_command('userdel', name)
        else:
            need(plan['pending_user'] == name, f'Аккаунт исчез без записи удаления: {name}')
        need(user(name) is None and not any(entry.pw_uid == item['uid'] for entry in pwd.getpwall()),
             f'Аккаунт не удалён: {name}')
        plan['removed_users'].append(name)
        plan['pending_user'] = None
        persist()
    for item_group in plan['groups']:
        name = item_group['name']
        if name in plan['removed_groups']:
            continue
        check(plan, stopped=True)
        if group(name) is not None:
            plan['pending_group'] = name
            persist()
            execute_command('groupdel', name)
        need(group(name) is None and not any(entry.gr_gid == item_group['gid'] for entry in grp.getgrall()),
             f'Группа не удалена: {name}')
        plan['removed_groups'].append(name)
        plan['pending_group'] = None
        persist()


def cleanup_registry(plan: RemovalPlan) -> None:
    """Retire successful ownership claims; both sides of atomic replace retry."""
    original = plan['ownership']
    if original is None:
        if private_directory(create=False) and not os.path.lexists(REGISTRY):
            lock = DIRECTORY / '.lock'
            if lock.exists():
                info = lock.lstat()
                need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                     stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                     'Небезопасная блокировка аккаунтов')
                lock.unlink()
            if not any(DIRECTORY.iterdir()):
                DIRECTORY.rmdir()
        return
    record: Ownership = {'version': original['version'], 'nonce': original['nonce'],
                         'users': {name: proof for name, proof in original['users'].items()
                                   if name not in plan['removed_users']},
                         'groups': {name: proof for name, proof in original['groups'].items()
                                    if name not in plan['removed_groups']}}
    raw = raw_registry()
    empty = not record['users'] and not record['groups']
    if raw is not None:
        next_digest = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        need(hashlib.sha256(raw).hexdigest() in (plan['registry_sha256'], next_digest),
             'Журнал аккаунтов изменился')
        if empty:
            REGISTRY.unlink()
        else:
            save(record)
    else:
        need(empty, 'Журнал сохраняемых аккаунтов исчез')
    if empty and private_directory(create=False):
        (DIRECTORY / '.lock').unlink(missing_ok=True)
        DIRECTORY.rmdir()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    fixed = sub.add_parser('ensure-fixed')
    fixed.add_argument('role', choices=('hub', 'web', 'shell', 'journal'))
    sub.add_parser('ensure-agent')
    sub.add_parser('ensure-group')
    args = parser.parse_args(argv)
    try:
        if args.operation == 'ensure-fixed':
            ensure_fixed(args.role)
        elif args.operation == 'ensure-agent':
            ensure_agent()
        else:
            ensure_group()
    except (AccountError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'SovaGrid: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
