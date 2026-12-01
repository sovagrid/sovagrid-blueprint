# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Bounded SSH RPC for the fixed, verified remote enrollment helper.

UI input is JSON stdin, never shell source. Stage capabilities are bound to this
RPC instance; restoring a journal descriptor first verifies remote ownership.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator
from typing import cast

from .platform_types import posix_processes, posix_signals
from .core import ConnectionOptions
from .installer_transport import InstallerTransport
from .installer import InstallError, ServerInstaller, _snapshot_with_digest
from .enrollment_protocol import (ACTIONS, FEATURE_ACTIONS, ERROR_MESSAGES, MAX_RPC, HelperError, ProtocolError,
    decode_reply, validate_platform, validate_request, validate_stage_descriptor)
from .enrollment_types import HelperReply, PreflightReply, StageDescriptor
from .windows_types import NativeLibrary

LOCAL_ERRORS = {
    "INVALID_REPLY": "Не удалось подтвердить ответ установщика. Проверьте состояние перед повтором.",
    "SSH_FAILED": "SSH не подтвердил действие. Проверьте соединение и состояние установки.",
    "TIMEOUT": "Сервер не ответил вовремя. Проверьте состояние установки перед повтором.",
    "CANCELLED": "Действие отменено. Проверьте сохранённое состояние установки.",
    "BUSY": "Дождитесь завершения текущего действия установки.",
    "STAGE_NOT_FOUND": "Временный пакет на сервере уже удалён. Подготовьте его заново.",
    "STAGE_INCOMPLETE": "Передача временного пакета не завершена. Подготовьте его заново.",
    "STAGE_BUSY": "Временный пакет используется другим действием. Дождитесь его завершения.",
}


class RPCError(RuntimeError):
    def __init__(self, code: str, *, stage: Stage | None = None) -> None:
        self.code = code if code in ERROR_MESSAGES or code in LOCAL_ERRORS else "INVALID_REPLY"
        self.stage = stage
        super().__init__((ERROR_MESSAGES | LOCAL_ERRORS)[self.code])


@dataclass(frozen=True)
class Stage:
    remote_dir: str
    sha256: str
    source_manifest_sha256: str
    helper_sha256: str
    stage_id: str
    _owner: object = field(default=None, repr=False, compare=False)
    _cleanup_only: bool = field(default=False, repr=False, compare=False)

    def descriptor(self) -> StageDescriptor:
        return validate_stage_descriptor({key: getattr(self, key) for key in
            ("remote_dir", "sha256", "source_manifest_sha256", "helper_sha256", "stage_id")})


class _WindowsJob:
    """Keep descendants killable even after the SSH parent has exited.

    https://learn.microsoft.com/windows/win32/procthread/job-objects
    The trusted OpenSSH executable is assigned immediately on creation; this
    is lifecycle cleanup, not a sandbox for adversarial local executables.
    """
    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes
        class Basic(ctypes.Structure):
            flags: int
            _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong),
                ("flags", wintypes.DWORD), ("min_working", ctypes.c_size_t), ("max_working", ctypes.c_size_t),
                ("active", wintypes.DWORD), ("affinity", ctypes.c_size_t),
                ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD)]
        class Counters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                ("reads", "writes", "other", "read_bytes", "write_bytes", "other_bytes")]
        class Extended(ctypes.Structure):
            basic: Basic
            _fields_ = [("basic", Basic), ("io", Counters), ("process_memory", ctypes.c_size_t),
                ("job_memory", ctypes.c_size_t), ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]
        library = cast(Callable[..., NativeLibrary], getattr(ctypes, "WinDLL"))
        self._api = library("kernel32", use_last_error=True)
        self._api.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        self._api.CreateJobObjectW.restype = wintypes.HANDLE
        self._api.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        self._api.SetInformationJobObject.restype = wintypes.BOOL
        self._api.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self._api.AssignProcessToJobObject.restype = wintypes.BOOL
        self._api.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self._api.TerminateJobObject.restype = wintypes.BOOL
        self._api.CloseHandle.argtypes = [wintypes.HANDLE]
        self._api.CloseHandle.restype = wintypes.BOOL
        self._handle: int | None = self._api.CreateJobObjectW(None, None)
        if not self._handle:
            raise OSError("Cannot create SSH lifecycle job")
        limits = Extended()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self._api.SetInformationJobObject(self._handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.close()
            raise OSError("Cannot restrict SSH lifecycle job")

    def assign(self, process: subprocess.Popen[bytes]) -> None:
        if not self._api.AssignProcessToJobObject(self._handle, int(getattr(process, "_handle"))):
            raise OSError("Cannot assign SSH lifecycle job")

    def terminate(self) -> None:
        if self._handle:
            self._api.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if self._handle:
            self._api.CloseHandle(self._handle)
            self._handle = None


# This source is carried by the trusted Connect executable, not read from the
# remote source tree. It runs before any bundled helper code is executed.
_REMOTE_COMMON = r'''from __future__ import annotations
from typing import TypedDict, cast

class Component(TypedDict):
    commit: str
    file_count: int

class Manifest(TypedDict):
    format: int
    components: dict[str, Component]
    sha256: dict[str, str]

class StageDescriptor(TypedDict):
    remote_dir: str
    sha256: str
    source_manifest_sha256: str
    helper_sha256: str
    stage_id: str

class StageMarker(TypedDict):
    protocol: int
    stage: StageDescriptor
    complete: bool

class EnrollmentState(TypedDict):
    kind: str
    source_files: dict[str, str]
    source_manifest_sha256: str

class Envelope(TypedDict):
    role: str
    action: str
    stage: StageDescriptor | None
    payload: dict[str, object]

class ExpectedState(TypedDict):
    source_manifest_sha256: str
    features_sha256: str
    policy_sha256: str
    state_sha256: str

class StageHeader(TypedDict):
    protocol: int
    stage: StageDescriptor
    archive_size: int

class StageCommand(TypedDict):
    stage: StageDescriptor
    action: str
from collections.abc import Mapping

import fcntl, hashlib, json, os, pathlib, re, stat, sys
MAX=32768
SELF='sovagrid-blueprint/deploy/remote_agent.py'
TARGET='/opt/sovagrid-agent-installer/remote_agent.py'
COMPONENTS={'sovagrid-blueprint','sovagrid-agent','sovagrid-hub','sovagrid-web','sovagrid-vpn'}
SHA=re.compile(r'[0-9a-f]{64}\Z')
class Stop(Exception):
    def __init__(self,code: str) -> None: self.code=code
def need(condition: object,code: str='SOURCE_UNTRUSTED') -> None:
    if not condition: raise Stop(code)
def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    value={}
    for key,item in items:
        need(key not in value,'INVALID_REQUEST'); value[key]=item
    return value
def parse(raw: bytes) -> object:
    try: return json.loads(raw,object_pairs_hook=pairs)
    except (ValueError,UnicodeError,TypeError,RecursionError): raise Stop('INVALID_REQUEST') from None
def emit(value: object) -> None: sys.stdout.buffer.write(json.dumps(value,separators=(',',':')).encode()+b'\n'); sys.stdout.buffer.flush()
def failure(code: str) -> None: emit({'protocol':1,'ok':False,'error':code})
def exact(value: object,fields: set[str]) -> None: need(isinstance(value,dict) and set(value)==set(fields),'INVALID_REQUEST')
def root() -> None: need(os.geteuid()==0,'ROOT_REQUIRED')
def inspect(path: str | pathlib.Path,directory: bool=False,private: bool=False) -> os.stat_result:
    path=pathlib.Path(path)
    need(path.is_absolute() and '..' not in path.parts)
    for parent in reversed(path.parents):
        item=os.lstat(parent)
        sticky=str(parent)=='/var/tmp' and stat.S_IMODE(item.st_mode)==0o1777
        need(stat.S_ISDIR(item.st_mode) and item.st_uid==0 and (not item.st_mode&0o022 or sticky))
    item=os.lstat(path)
    need(item.st_uid==0 and not item.st_mode&0o022)
    need(stat.S_ISDIR(item.st_mode) if directory else stat.S_ISREG(item.st_mode) and item.st_nlink==1)
    if private: need(stat.S_IMODE(item.st_mode)==(0o700 if directory else 0o600))
    return item
def read(path: str,limit: int,private: bool=False) -> bytes:
    inspect(path,private=private)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        item=os.fstat(fd); need(stat.S_ISREG(item.st_mode) and item.st_nlink==1 and item.st_uid==0 and not item.st_mode&0o022)
        need(item.st_size<=limit)
        data=bytearray()
        while len(data)<=limit:
            chunk=os.read(fd,min(131072,limit-len(data)+1))
            if not chunk: break
            data.extend(chunk)
        need(len(data)<=limit)
        return bytes(data)
    finally: os.close(fd)
def file_hash(path: str,limit: int) -> tuple[str, int]:
    inspect(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        item=os.fstat(fd); need(item.st_uid==0 and stat.S_ISREG(item.st_mode) and item.st_nlink==1 and not item.st_mode&0o022 and item.st_size<=limit)
        total=0; result=hashlib.sha256()
        while True:
            chunk=os.read(fd,131072)
            if not chunk: break
            total+=len(chunk); need(total<=limit); result.update(chunk)
        return result.hexdigest(),total
    finally: os.close(fd)
def safe_name(name: object) -> str:
    need(isinstance(name,str) and 1<=len(name)<=240 and name.isascii() and '\\' not in name)
    name=cast(str,name)
    parts=name.split('/')
    need(all(part not in ('','.','..') and re.fullmatch(r'[A-Za-z0-9_.@-]+',part) for part in parts))
    need(name=='sovagrid-bundle.json' or parts[0] in COMPONENTS)
    return name
def manifest(raw: bytes) -> Manifest:
    value_raw=parse(raw); exact(value_raw,{'format','components','sha256'}); value=cast(Manifest,value_raw)
    need(type(value['format']) is int and value['format']==1 and isinstance(value['components'],dict) and set(value['components'])==COMPONENTS)
    need(isinstance(value['sha256'],dict) and 1<=len(value['sha256'])<=4096 and SELF in value['sha256'])
    for name,sha in value['sha256'].items(): safe_name(name); need(isinstance(sha,str) and SHA.fullmatch(sha))
    for name,record in value['components'].items():
        exact(record,{'commit','file_count'})
        need(isinstance(record['commit'],str) and re.fullmatch(r'[0-9a-f]{40}',record['commit']))
        need(type(record['file_count']) is int and record['file_count']>0 and record['file_count']==sum(n.startswith(name+'/') for n in value['sha256']))
    return value
def source(path: str,expected_manifest: str | None=None,expected_helper: str | None=None,caller_manifest: str | None=None) -> bytes:
    inspect(path,directory=True)
    raw=read(path+'/sovagrid-bundle.json',524288)
    need(expected_manifest is None or hashlib.sha256(raw).hexdigest()==expected_manifest,'SOURCE_CHANGED')
    need(caller_manifest is None or hashlib.sha256(raw).hexdigest()==caller_manifest,'STALE_PREVIEW')
    value=manifest(raw); actual: set[str]=set(); expanded=0; entries=0
    for directory,dirs,files in os.walk(path,followlinks=False):
        inspect(directory,directory=True)
        for name in dirs: inspect(directory+'/'+name,directory=True)
        for name in files:
            absolute=directory+'/'+name; relative=pathlib.Path(absolute).relative_to(path).as_posix(); safe_name(relative)
            entries+=1; need(entries<=4097)
            if relative=='sovagrid-bundle.json': continue
            need(relative in value['sha256'])
            sha,size=file_hash(absolute,33554432); expanded+=size; need(expanded<=268435456)
            need(sha==value['sha256'][relative],'SOURCE_CHANGED'); actual.add(relative)
    need(actual==set(value['sha256']))
    code=read(path+'/'+SELF,1048576)
    need(b'SOVAGRID_REMOTE_AGENT_HELPER_V1' in code)
    need(expected_helper is None or hashlib.sha256(code).hexdigest()==expected_helper,'SOURCE_CHANGED')
    return code
def descriptor(value: object) -> StageDescriptor:
    exact(value,{'remote_dir','sha256','source_manifest_sha256','helper_sha256','stage_id'})
    value=cast(StageDescriptor,value)
    need(isinstance(value['stage_id'],str) and re.fullmatch(r'[0-9a-f]{32}',value['stage_id']),'INVALID_REQUEST')
    need(value['remote_dir']=='/var/tmp/sovagrid-agent-enroll.'+value['stage_id'],'INVALID_REQUEST')
    need(all(isinstance(cast(Mapping[str, str],value)[key],str) and SHA.fullmatch(cast(Mapping[str, str],value)[key]) for key in ('sha256','source_manifest_sha256','helper_sha256')),'INVALID_REQUEST')
    return value
def stage_info(value: StageDescriptor,complete: bool=True) -> StageMarker:
    value=descriptor(value); path=value['remote_dir']
    if not os.path.lexists(path): raise Stop('STAGE_NOT_FOUND')
    inspect(path,directory=True,private=True)
    marker_raw=parse(read(path+'/stage.json',4096,private=True)); exact(marker_raw,{'protocol','stage','complete'}); marker=cast(StageMarker,marker_raw)
    need(type(marker['protocol']) is int and marker['protocol']==1 and marker['stage']==value and type(marker['complete']) is bool)
    if complete: need(marker['complete'],'STAGE_INCOMPLETE')
    return marker
def stage_lock(value: StageDescriptor) -> int:
    path=value['remote_dir']+'/rpc.lock'; inspect(path,private=True)
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
    try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: os.close(fd); raise Stop('STAGE_BUSY')
    return fd
def checked_stage(value: StageDescriptor) -> bytes:
    stage_info(value)
    need(file_hash(value['remote_dir']+'/bundle.tar.gz',67108864)[0]==value['sha256'],'SOURCE_CHANGED')
    return source(value['remote_dir']+'/source',value['source_manifest_sha256'],value['helper_sha256'])
def installed_target(caller_manifest: str | None=None) -> bytes:
    state=parse(read('/var/lib/sovagrid-agent-enrollment/state.json',4194304,private=True))
    need(isinstance(state,dict) and state.get('kind')=='target' and isinstance(state.get('source_files'),dict))
    state=cast(EnrollmentState,state)
    raw=read('/opt/sovagrid-agent-installer/source-manifest.json',524288)
    need(hashlib.sha256(raw).hexdigest()==state.get('source_manifest_sha256'),'SOURCE_CHANGED')
    need(caller_manifest is None or hashlib.sha256(raw).hexdigest()==caller_manifest,'STALE_PREVIEW')
    value=manifest(raw); expected={TARGET:value['sha256'][SELF]}
    legal={'LICENSE','NOTICE','ATTRIBUTION.md','README.md','THIRD_PARTY_NOTICES.txt','deploy/sovagrid-agent.service'}
    for name,sha in value['sha256'].items():
        if not name.startswith('sovagrid-agent/'): continue
        relative=name[len('sovagrid-agent/'):]
        if relative in legal or relative.startswith('sovagrid_agent/') and relative.endswith('.py') and '__pycache__' not in relative.split('/'):
            expected['/opt/sovagrid-agent/'+relative]=sha
    need({'/opt/sovagrid-agent/sovagrid_agent/__main__.py','/opt/sovagrid-agent/LICENSE','/opt/sovagrid-agent/NOTICE','/opt/sovagrid-agent/ATTRIBUTION.md','/opt/sovagrid-agent/deploy/sovagrid-agent.service'}<=set(expected))
    need(state['source_files']==expected,'SOURCE_CHANGED')
    for path,sha in expected.items(): need(file_hash(path,33554432)[0]==sha,'SOURCE_CHANGED')
    code=read(TARGET,1048576); need(b'SOVAGRID_REMOTE_AGENT_HELPER_V1' in code)
    return code
'''

_PREFLIGHT = r'''
from typing import IO, cast
import json,os,platform,re,subprocess,sys
SOVAGRID_MIN_PYTHON = '3.10'
SOVAGRID_MIN_SYSTEMD = '247'
try:
    if sys.platform!='linux' or sys.version_info<tuple(map(int,SOVAGRID_MIN_PYTHON.split('.'))) or not os.path.isdir('/proc/self'): raise ValueError('platform')
    if not os.path.isdir('/run/systemd/system'): raise ValueError('systemd')
    values={}
    for name in ('/usr/lib/os-release','/etc/os-release'):
        try:
            with open(name,encoding='utf-8') as stream: raw=stream.read(8193)
            if len(raw)>8192: continue
        except (OSError,UnicodeError): continue
        for line in raw.splitlines():
            key,sep,value=line.partition('=')
            if sep: values[key]=value.strip('"\'')
        break
    distribution=values.get('ID','linux')
    if re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}',distribution) is None: distribution='linux'
    release=values.get('VERSION_ID','rolling' if distribution=='arch' else 'unknown')
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,63}',release) is None: release='unknown'
    child=subprocess.Popen(['/usr/bin/systemctl','show','--property=Version','--value'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    output=cast('IO[bytes]',child.stdout)
    try: data=output.read(256)
    finally:
        if child.poll() is None: child.kill()
        exit_status=child.wait(timeout=5); output.close()
    match=re.match(rb'([0-9]+)',data)
    if exit_status != 0 or match is None or int(match.group(1))<int(SOVAGRID_MIN_SYSTEMD): raise ValueError('systemd')
    version=match.group(1).decode('ascii')
    active=subprocess.run(['/usr/bin/systemctl','is-system-running'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=False)
    if active.returncode not in (0,1) or active.stdout.strip() not in (b'running',b'degraded'): raise ValueError('systemd')
    identity=({'ubuntu_version':release} if distribution=='ubuntu' else
              {'distribution':distribution,'version':release})
    result={'protocol':1,'ok':True,'euid':os.geteuid(),**identity,'python_version':platform.python_version(),'systemd_version':version}
except ValueError as error:
    result={'protocol':1,'ok':False,'error':'UNSUPPORTED_SYSTEMD' if str(error)=='systemd' else 'UNSUPPORTED_PLATFORM'}
except Exception:
    result={'protocol':1,'ok':False,'error':'UNSUPPORTED_PLATFORM'}
sys.stdout.write(json.dumps(result,separators=(',',':'))+'\n')
sys.exit(0 if result['ok'] else 1)
'''

_CALL_SCRIPT = _REMOTE_COMMON + r'''import io

try:
    root(); raw=sys.stdin.buffer.read(MAX+1); need(len(raw)<=MAX,'INVALID_REQUEST')
    envelope_raw=parse(raw); exact(envelope_raw,{'role','action','stage','payload'}); envelope=cast(Envelope,envelope_raw)
    role,action=envelope['role'],envelope['action']
    choices={'target-preview','target-prepare','target-transport','target-registered','target-activate','target-status','target-remove','hub-preview','hub-authorize','hub-status','hub-revoke','target-features-status','target-features-preview','target-features-apply'}
    need(role in ('hub','target') and action in choices and action.startswith(role+'-'),'INVALID_REQUEST')
    need(not action.startswith('target-features-') or envelope['stage'] is not None,'INVALID_REQUEST')
    payload=envelope['payload']; need(isinstance(payload,dict),'INVALID_REQUEST')
    encoded=json.dumps(payload,separators=(',',':'),ensure_ascii=False).encode(); need(len(encoded)<=MAX,'INVALID_REQUEST')
    requested=payload.get('expected'); caller_manifest=None
    if requested is not None:
        exact(requested,{'source_manifest_sha256','features_sha256','policy_sha256','state_sha256'})
        requested=cast(ExpectedState,requested)
        need(all(isinstance(item,str) and SHA.fullmatch(item) for item in requested.values()),'INVALID_REQUEST')
        caller_manifest=requested['source_manifest_sha256']
    lock_fd=None
    if role=='hub':
        need(envelope['stage'] is None,'INVALID_REQUEST')
        read('/var/lib/sovagrid/.managed-by-run-sh',1024,private=True)
        path='/opt/sovagrid-src/'+SELF; code=source('/opt/sovagrid-src',caller_manifest=caller_manifest)
    elif envelope['stage'] is not None:
        value=descriptor(envelope['stage']); stage_info(value); lock_fd=stage_lock(value)
        need(caller_manifest is None or caller_manifest==value['source_manifest_sha256'],'STALE_PREVIEW')
        code=checked_stage(value)
        path=value['remote_dir']+'/source/'+SELF
    else:
        path=TARGET; code=installed_target(caller_manifest)
    sys.argv=[path,action]; sys.stdin=io.TextIOWrapper(io.BytesIO(encoded),encoding='utf-8')
    exec(compile(code,path,'exec'),{'__name__':'__main__','__file__':path})
except Stop as error: failure(error.code); sys.exit(1)
except Exception: failure('SOURCE_UNTRUSTED'); sys.exit(1)
'''

_STAGE_SCRIPT = _REMOTE_COMMON + r'''import shutil, tarfile
from typing import IO

created=False; value: StageDescriptor | None=None
def marker(complete: bool) -> None:
    path=cast(StageDescriptor,value)['remote_dir']+'/stage.json'
    data=json.dumps({'protocol':1,'stage':value,'complete':complete},separators=(',',':')).encode()
    temporary=path+'.new'; fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream: stream.write(data); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary,path)
def cleanup() -> None:
    if created:
        stage_info(cast(StageDescriptor,value),False)
        need(shutil.rmtree.avoids_symlink_attacks)
        shutil.rmtree(cast(StageDescriptor,value)['remote_dir'])
try:
    header:object
    root(); os.umask(0o077); header=sys.stdin.buffer.readline(4097); need(len(header)<=4096 and header.endswith(b'\n'),'INVALID_REQUEST')
    header=parse(header); exact(header,{'protocol','stage','archive_size'}); header=cast(StageHeader,header)
    need(type(header['protocol']) is int and header['protocol']==1,'INVALID_REQUEST')
    value=descriptor(header['stage']); size=header['archive_size']
    need(type(size) is int and 0<size<=67108864,'INVALID_REQUEST')
    inspect('/var',directory=True)
    tmp=os.lstat('/var/tmp'); need(stat.S_ISDIR(tmp.st_mode) and tmp.st_uid==0 and stat.S_IMODE(tmp.st_mode)==0o1777)
    os.mkdir(value['remote_dir'],0o700); created=True
    lock_fd=os.open(value['remote_dir']+'/rpc.lock',os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB); marker(False)
    fd=os.open(value['remote_dir']+'/bundle.tar.gz',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    digest=hashlib.sha256(); remaining=size
    with os.fdopen(fd,'wb') as output:
        while remaining:
            chunk=sys.stdin.buffer.read(min(131072,remaining)); need(chunk,'SOURCE_UNTRUSTED')
            output.write(chunk); digest.update(chunk); remaining-=len(chunk)
        need(not sys.stdin.buffer.read(1),'SOURCE_UNTRUSTED'); output.flush(); os.fsync(output.fileno())
    need(digest.hexdigest()==value['sha256'],'SOURCE_CHANGED')
    base=value['remote_dir']+'/source'; os.mkdir(base,0o755); seen: set[str]=set(); expanded=0
    with tarfile.open(value['remote_dir']+'/bundle.tar.gz','r:gz') as archive:
        need(not archive.pax_headers)
        for item in archive:
            name=safe_name(item.name.rstrip('/') if item.isdir() else item.name)
            need(name not in seen and len(seen)<8192 and not item.pax_headers); seen.add(name)
            need(item.mode in ((0o755,) if item.isdir() else (0o644,0o755)))
            absolute=base+'/'+name
            if item.isdir():
                os.makedirs(absolute,mode=0o755,exist_ok=True); inspect(absolute,directory=True); continue
            need(item.isfile() and 0<=item.size<=33554432); expanded+=item.size; need(expanded<=268435456)
            os.makedirs(str(pathlib.Path(absolute).parent),mode=0o755,exist_ok=True)
            fd=os.open(absolute,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,item.mode)
            with os.fdopen(fd,'wb') as output:
                stream=cast(IO[bytes],archive.extractfile(item)); need(stream is not None); remaining=item.size
                while remaining:
                    chunk=stream.read(min(131072,remaining)); need(chunk); output.write(chunk); remaining-=len(chunk)
                output.flush(); os.fsync(output.fileno())
    source(base,value['source_manifest_sha256'],value['helper_sha256']); marker(True)
    emit({'protocol':1,'ok':True,'stage':value})
except Stop as error:
    try: cleanup()
    except Exception: failure('CLEANUP_REQUIRED'); sys.exit(1)
    failure(error.code); sys.exit(1)
except Exception:
    try: cleanup()
    except Exception: failure('CLEANUP_REQUIRED'); sys.exit(1)
    failure('SOURCE_UNTRUSTED'); sys.exit(1)
'''

_STAGE_CONTROL = _REMOTE_COMMON + r'''import shutil

try:
    root(); raw=sys.stdin.buffer.read(MAX+1); need(len(raw)<=MAX,'INVALID_REQUEST')
    value:object
    value=parse(raw); exact(value,{'stage','action'}); value=cast(StageCommand,value); operation=value['action']; value=descriptor(value['stage'])
    need(operation in ('recover','recover_cleanup','cleanup'),'INVALID_REQUEST')
    if operation=='cleanup' and not os.path.lexists(value['remote_dir']):
        emit({'protocol':1,'ok':True,'cleaned':True}); sys.exit(0)
    info=stage_info(value,operation=='recover'); lock_fd=stage_lock(value)
    info=stage_info(value,operation=='recover')
    if info['complete']: checked_stage(value)
    if operation!='recover':
        # Even partial uploads may contain only regular owned scratch files.
        count=0
        for directory,dirs,files in os.walk(value['remote_dir'],followlinks=False):
            inspect(directory,directory=True)
            for name in dirs: inspect(directory+'/'+name,directory=True)
            for name in files: inspect(directory+'/'+name); count+=1; need(count<=8197)
    if operation in ('recover','recover_cleanup'): emit({'protocol':1,'ok':True,'stage':value})
    else:
        need(shutil.rmtree.avoids_symlink_attacks); shutil.rmtree(value['remote_dir'])
        emit({'protocol':1,'ok':True,'cleaned':True})
except Stop as error: failure(error.code); sys.exit(1)
except SystemExit: raise
except Exception: failure('SOURCE_UNTRUSTED'); sys.exit(1)
'''


class AgentRPC:
    def __init__(
        self, options: ConnectionOptions, *, role: str,
        progress: Callable[[str], None] | None = None,
        popen: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    ) -> None:
        if role not in ("hub", "target"):
            raise ValueError("role must be hub or target")
        self.options = options.validated()
        self.role = role
        self._progress = progress or (lambda _message: None)
        self._popen = popen
        self._lock = threading.Lock()
        self._operation_lock = threading.RLock()
        self._cancelled = threading.Event()
        self._process: subprocess.Popen[bytes] | None = None
        self._prefix: str | None = None
        self._owner = object()
        self._stages: dict[str, Stage] = {}
        self._installer: InstallerTransport = ServerInstaller(self.options, popen=self._spawn)
        self._timeouts = {"preflight": 30, "stage": 180, "cleanup": 30,
            **{action: 30 for action in ACTIONS}, "target-prepare": 120, "target-transport": 60,
            "target-registered": 60, "target-activate": 60, "target-remove": 120, "hub-revoke": 120,
            "target-features-apply": 180}

    def _spawn(self, argv: list[str], **kwargs: object) -> subprocess.Popen[bytes]:
        job = None
        if os.name == "posix":
            kwargs["start_new_session"] = True
        elif os.name == "nt":
            kwargs["creationflags"] = cast(int, kwargs.get("creationflags", 0)) | getattr(subprocess, "CREATE_NO_WINDOW") | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP")
            job = _WindowsJob()
        process = None
        try:
            process = self._popen(argv, **kwargs)
            if job is not None:
                job.assign(process)
                setattr(process, "_sovagrid_rpc_job", job)
            return process
        except Exception:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if process is not None:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
            if job is not None:
                job.close()
            raise

    @contextmanager
    def _operation(self) -> Iterator[None]:
        if not self._operation_lock.acquire(blocking=False):
            raise RPCError("BUSY")
        try:
            self._check_cancelled()
            yield
        finally:
            self._operation_lock.release()

    def _check_cancelled(self) -> None:
        if self._cancelled.is_set():
            raise RPCError("CANCELLED")

    def cancel(self) -> None:
        # The worker owns process-tree termination and pipe/thread reaping.
        # This method is safe to call directly from a GUI event handler.
        self._cancelled.set()

    @staticmethod
    def _kill(process: subprocess.Popen[bytes]) -> None:
        if os.name == "posix":
            try:
                posix_processes.killpg(process.pid, posix_signals.SIGKILL)
            except ProcessLookupError:
                pass
        elif os.name == "nt":
            job = getattr(process, "_sovagrid_rpc_job", None)
            if job is not None:
                job.terminate()
        if process.poll() is None:
            process.kill()

    def _exchange(
        self, script: str, chunks: Iterable[bytes], timeout: float, *, prefix: str | None = None,
    ) -> tuple[bytes, int]:
        self._check_cancelled()
        command_prefix = self._prefix if prefix is None else prefix
        assert command_prefix is not None
        command = command_prefix + "/usr/bin/python3 -I -c " + shlex.quote(script)
        with self._installer._session() as (config, helper):
            try:
                # RPC measures the actual login EUID and owns its explicit sudo
                # prefix. Installer elevation would hide that probe or nest sudo.
                process = self._installer._ssh(config, helper, command,
                    input_file=subprocess.PIPE, privileged=False)
            except (OSError, InstallError):
                raise RPCError("SSH_FAILED") from None
            with self._lock:
                self._process = process
            assert process.stdout is not None and process.stdin is not None
            stdout, stdin = process.stdout, process.stdin
            output = bytearray()
            overflow = threading.Event()
            errors = []
            def read() -> None:
                try:
                    while True:
                        part = stdout.read(min(4096, MAX_RPC - len(output) + 1))
                        if not part:
                            return
                        output.extend(part)
                        if len(output) > MAX_RPC:
                            overflow.set()
                            return
                except (OSError, ValueError):
                    errors.append("read")
            def write() -> None:
                try:
                    for part in chunks:
                        self._check_cancelled()
                        view = memoryview(part)
                        while view:
                            count = stdin.write(view)
                            if not count:
                                raise OSError
                            view = view[count:]
                    stdin.flush()
                except (OSError, ValueError, RPCError):
                    errors.append("write")
                finally:
                    try:
                        stdin.close()
                    except (OSError, ValueError):
                        pass
            reader = threading.Thread(target=read, daemon=True, name="sovagrid-rpc-reader")
            writer = threading.Thread(target=write, daemon=True, name="sovagrid-rpc-writer")
            reader.start()
            writer.start()
            deadline = time.monotonic() + timeout
            failure = None
            try:
                while process.poll() is None or reader.is_alive() or writer.is_alive():
                    if self._cancelled.is_set():
                        failure = "CANCELLED"
                        break
                    if overflow.is_set():
                        failure = "INVALID_REPLY"
                        break
                    if time.monotonic() >= deadline:
                        failure = "TIMEOUT"
                        break
                    self._cancelled.wait(0.02)
                if failure:
                    self._kill(process)
                process.wait(timeout=5)
                reader.join(5)
                writer.join(5)
                if reader.is_alive() or writer.is_alive():
                    raise RPCError("CLEANUP_REQUIRED")
                if failure:
                    raise RPCError(failure)
                self._check_cancelled()
                if overflow.is_set() or errors and process.returncode == 0:
                    raise RPCError("INVALID_REPLY")
                assert process.returncode is not None
                return bytes(output), process.returncode
            except (OSError, subprocess.TimeoutExpired):
                raise RPCError("SSH_FAILED") from None
            finally:
                if process.poll() is None:
                    self._kill(process)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                for stream in (stdout, stdin):
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass
                reader.join(5)
                writer.join(5)
                with self._lock:
                    if self._process is process:
                        self._process = None
                with self._installer._lock:
                    if self._installer._process is process:
                        self._installer._process = None
                job = getattr(process, "_sovagrid_rpc_job", None)
                if job is not None:
                    job.close()

    @staticmethod
    def _json(value: object) -> bytes:
        try:
            raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise RPCError("INVALID_REQUEST") from None
        if len(raw) > MAX_RPC:
            raise RPCError("INVALID_REQUEST")
        return raw

    @staticmethod
    def _public(raw: bytes, code: int) -> dict[str, object]:
        try:
            def pairs(items: Iterable[tuple[str, object]]) -> dict[str, object]:
                result: dict[str, object] = {}
                for key, value in items:
                    if key in result:
                        raise ProtocolError()
                    result[key] = value
                return result
            if not raw or len(raw) > MAX_RPC:
                raise ProtocolError()
            value = json.loads(raw, object_pairs_hook=pairs)
            if not isinstance(value, dict) or type(value.get("protocol")) is not int or value["protocol"] != 1 or type(value.get("ok")) is not bool:
                raise ProtocolError()
            if value["ok"] is False:
                if set(value) != {"protocol", "ok", "error"} or not isinstance(value["error"], str) or value["error"] not in ERROR_MESSAGES | LOCAL_ERRORS:
                    raise ProtocolError()
                raise RPCError(value["error"])
            if code != 0:
                raise RPCError("SSH_FAILED")
            return cast(dict[str, object], value)
        except (ValueError, UnicodeError, RecursionError):
            raise RPCError("INVALID_REPLY") from None

    def preflight(self) -> PreflightReply:
        with self._operation():
            self._progress("Проверка Linux, Python, systemd и прав установки по SSH…")
            def probe(prefix: str) -> PreflightReply:
                raw, code = self._exchange(_PREFLIGHT, (), self._timeouts["preflight"], prefix=prefix)
                value = self._public(raw, code)
                euid = value.get("euid")
                if type(euid) is not int or not 0 <= euid <= 2**31 - 1:
                    raise RPCError("INVALID_REPLY")
                try:
                    validate_platform({key: item for key, item in value.items() if key not in {"protocol", "ok", "euid"}})
                except ProtocolError:
                    raise RPCError("INVALID_REPLY") from None
                return cast(PreflightReply, value)
            value = probe("")
            prefix = ""
            if value["euid"] != 0:
                try:
                    value = probe("sudo -n -- ")
                except RPCError as error:
                    if error.code in ("SSH_FAILED", "INVALID_REPLY"):
                        raise RPCError("ROOT_REQUIRED") from None
                    raise
                prefix = "sudo -n -- "
            if value["euid"] != 0:
                raise RPCError("ROOT_REQUIRED")
            self._check_cancelled()
            self._prefix = prefix
            return value

    def _ready(self) -> None:
        if self._prefix is None:
            self.preflight()

    def _owned(self, stage: object) -> Stage:
        if not isinstance(stage, Stage) or stage._owner is not self._owner or self._stages.get(stage.stage_id) is not stage:
            raise RPCError("OWNERSHIP_CONFLICT")
        try:
            stage.descriptor()
        except ProtocolError:
            raise RPCError("OWNERSHIP_CONFLICT") from None
        return stage

    def call(self, action: str, payload: object, stage: Stage | None = None) -> HelperReply:
        with self._operation():
            if not isinstance(action, str) or action not in ACTIONS or not action.startswith(self.role + "-") or stage is not None and self.role != "target":
                raise RPCError("INVALID_REQUEST")
            if action in FEATURE_ACTIONS and stage is None:
                raise RPCError("INVALID_REQUEST")
            try:
                clean = validate_request(action, payload)
            except (ProtocolError, TypeError):
                raise RPCError("INVALID_REQUEST") from None
            if stage is not None:
                self._owned(stage)
                if stage._cleanup_only:
                    raise RPCError("STAGE_INCOMPLETE")
            self._ready()
            envelope = {"role": self.role, "action": action, "stage": stage.descriptor() if stage else None, "payload": clean}
            raw, code = self._exchange(_CALL_SCRIPT, (self._json(envelope),), self._timeouts[action])
            self._public(raw, code)
            try:
                result = decode_reply(action, raw, request=clean)
                self._check_cancelled()
                return result
            except HelperError as error:
                raise RPCError(error.code) from None
            except ProtocolError:
                raise RPCError("INVALID_REPLY") from None

    def stage_target(
        self, bundle: Path | str, sha256: str,
        *, checkpoint: Callable[[StageDescriptor], None] | None = None,
    ) -> Stage:
        """Checkpoint receives a public descriptor before any remote creation."""
        with self._operation():
            if self.role != "target":
                raise RPCError("INVALID_REQUEST")
            if not isinstance(sha256, str) or re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
                raise RPCError("INVALID_REQUEST")
            with tempfile.TemporaryDirectory(prefix="sovagrid-agent-rpc-") as temporary:
                snapshot = Path(temporary) / "bundle.tar.gz"
                try:
                    summary, actual = _snapshot_with_digest(Path(bundle), snapshot, sha256)
                    with tarfile.open(snapshot, "r:gz") as archive:
                        manifest_stream = archive.extractfile("sovagrid-bundle.json")
                        if manifest_stream is None:
                            raise RPCError("SOURCE_UNTRUSTED")
                        manifest = manifest_stream.read(524289)
                        helper = archive.extractfile("sovagrid-blueprint/deploy/remote_agent.py")
                        if helper is None:
                            raise RPCError("SOURCE_UNTRUSTED")
                        code = helper.read(1048577)
                    if len(manifest) > 524288 or len(code) > 1048576 or b"SOVAGRID_REMOTE_AGENT_HELPER_V1" not in code:
                        raise RPCError("SOURCE_UNTRUSTED")
                except (OSError, InstallError, tarfile.TarError, KeyError):
                    raise RPCError("SOURCE_UNTRUSTED") from None
                identifier = uuid.uuid4().hex
                stage = Stage("/var/tmp/sovagrid-agent-enroll." + identifier, actual,
                    hashlib.sha256(manifest).hexdigest(), hashlib.sha256(code).hexdigest(), identifier, self._owner)
                self._stages[identifier] = stage
                if checkpoint is not None:
                    checkpoint(stage.descriptor())
                self._ready()
                header = self._json({"protocol": 1, "stage": stage.descriptor(), "archive_size": summary.size}) + b"\n"
                def chunks() -> Iterator[bytes]:
                    yield header
                    with snapshot.open("rb") as stream:
                        yield from iter(lambda: stream.read(131072), b"")
                try:
                    raw, status = self._exchange(_STAGE_SCRIPT, chunks(), self._timeouts["stage"])
                    value = self._public(raw, status)
                    if set(value) != {"protocol", "ok", "stage"} or validate_stage_descriptor(value["stage"]) != stage.descriptor():
                        raise RPCError("INVALID_REPLY")
                    self._check_cancelled()
                    return stage
                except ProtocolError:
                    raise RPCError("INVALID_REPLY", stage=stage) from None
                except RPCError as error:
                    error.stage = stage
                    raise

    def recover_stage(self, descriptor: object, *, for_cleanup: bool = False) -> Stage:
        with self._operation():
            if self.role != "target":
                raise RPCError("INVALID_REQUEST")
            try:
                clean = validate_stage_descriptor(descriptor)
            except ProtocolError:
                raise RPCError("OWNERSHIP_CONFLICT") from None
            self._ready()
            if type(for_cleanup) is not bool:
                raise RPCError("INVALID_REQUEST")
            raw, status = self._exchange(_STAGE_CONTROL, (self._json({"action": "recover_cleanup" if for_cleanup else "recover", "stage": clean}),), self._timeouts["cleanup"])
            result = self._public(raw, status)
            if set(result) != {"protocol", "ok", "stage"} or result["stage"] != clean:
                raise RPCError("INVALID_REPLY")
            self._check_cancelled()
            stage = Stage(**clean, _owner=self._owner, _cleanup_only=for_cleanup)
            self._stages[stage.stage_id] = stage
            return stage

    def cleanup_stage(self, stage: Stage) -> None:
        with self._operation():
            self._owned(stage)
            if self.role != "target":
                raise RPCError("INVALID_REQUEST")
            self._ready()
            raw, status = self._exchange(_STAGE_CONTROL, (self._json({"action": "cleanup", "stage": stage.descriptor()}),), self._timeouts["cleanup"])
            result = self._public(raw, status)
            if result != {"protocol": 1, "ok": True, "cleaned": True}:
                raise RPCError("INVALID_REPLY")
            self._check_cancelled()
            self._stages.pop(stage.stage_id, None)
