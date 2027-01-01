"""Unprivileged, bounded public-source ingestion. Never execute archive content."""
import base64
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import socket
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit
import zipfile
from uuid import UUID

MAX_ZIP=12*1024*1024
MAX_TOTAL=24*1024*1024
MAX_FILE=8*1024*1024
MAX_FILES=1500
MAX_ARTIFACT=36*1024*1024
SPOOL=Path('/var/lib/cloudpanel-control/sources')


def safe_path(value):
    if not isinstance(value,str) or len(value)>240 or not re.fullmatch(r'[A-Za-z0-9_@.+/ -]+',value):
        raise ValueError('Unsupported source filename')
    parts=value.split('/')
    if len(parts)>16:raise ValueError('Source path depth exceeded')
    if any(p in {'','.','..'} or p.endswith((' ','.')) or p.lower() in {'.git','.hg','.svn'} for p in parts):
        raise ValueError('Unsafe source path')
    return parts


DOTNET_UPLOAD_HINT=('dotnet is run-only (no build): publish the app locally and upload the '
    'framework-dependent output.')


def file_budget_error(kind,name,observed):
    """Per-file oversize error. dotnet names the limit, the file and the size."""
    if kind=='dotnet':
        return ValueError("dotnet upload file '%s' is %d bytes, over the %d byte (8 MiB) per-file limit. %s"
            %(name,observed,MAX_FILE,DOTNET_UPLOAD_HINT))
    return ValueError('Expanded source size exceeded')


def total_budget_error(kind,observed,fallback='Expanded source size exceeded'):
    """Total oversize error. dotnet names the limit and the observed total."""
    if kind=='dotnet':
        return ValueError('dotnet upload expands to %d bytes, over the %d byte (24 MiB) total limit. %s'
            %(observed,MAX_TOTAL,DOTNET_UPLOAD_HINT))
    return ValueError(fallback)


def canonical_files(entries,kind=None):
    if not entries or len(entries)>MAX_FILES:raise ValueError('Source file count exceeded')
    seen=set(); directories={}; files=[]; total=0
    for name,data in sorted(entries):
        components=safe_path(name)
        for index in range(1,len(components)):
            prefix='/'.join(components[:index]);key=prefix.casefold()
            if key in directories and directories[key]!=prefix:raise ValueError('Case ambiguous directory')
            directories[key]=prefix
            if len(directories)+len(seen)>3000:raise ValueError('Source filesystem node budget exceeded')
        lower=name.casefold()
        if lower in seen or any(lower.startswith(p+'/') or p.startswith(lower+'/') for p in seen):
            raise ValueError('Duplicate or colliding source path')
        seen.add(lower)
        if len(directories)+len(seen)>3000:raise ValueError('Source filesystem node budget exceeded')
        total+=len(data)
        if len(data)>MAX_FILE:raise file_budget_error(kind,name,len(data))
        if total>MAX_TOTAL:raise total_budget_error(kind,total)
        files.append({'path':name,'sha256':hashlib.sha256(data).hexdigest(),'data':base64.b64encode(data).decode()})
    return json.dumps({'version':1,'files':files},separators=(',',':')).encode()


def zip_artifact(raw,strip_root=False,kind=None):
    if len(raw)>MAX_ZIP:raise ValueError('ZIP exceeds 12 MiB')
    entries=[]; total=0; names=set(); infos=[]
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if len(archive.infolist())>MAX_FILES:raise ValueError('ZIP entry count exceeded')
        for item in archive.infolist():
            name=item.filename.rstrip('/') if item.is_dir() else item.filename
            safe_path(name)
            mode=item.external_attr>>16
            file_type=stat.S_IFMT(mode)
            if item.flag_bits&1 or file_type not in {0,stat.S_IFREG,stat.S_IFDIR} or (file_type==stat.S_IFDIR)!=item.is_dir() and file_type:
                raise ValueError('Only regular files and directories are allowed')
            if name.casefold() in names:raise ValueError('Duplicate ZIP path')
            names.add(name.casefold())
            if kind=='dotnet' and item.file_size>MAX_FILE:raise file_budget_error(kind,name,item.file_size)
            if item.file_size>MAX_FILE or item.file_size>max(item.compress_size*200,1024*1024):raise ValueError('ZIP expansion ratio exceeded')
            total+=item.file_size
            if total>MAX_TOTAL:raise total_budget_error(kind,total,'Expanded ZIP exceeds 24 MiB')
            infos.append(item)
        prefix=''
        if strip_root:
            roots={i.filename.split('/')[0] for i in infos}
            if len(roots)!=1:raise ValueError('Repository archive root invalid')
            prefix=next(iter(roots))+'/'
        for item in infos:
            if item.is_dir():continue
            name=item.filename[len(prefix):] if prefix else item.filename
            if name.split('/')[0].startswith('.katman-'):raise ValueError('Reserved deployment source path')
            data=archive.read(item)
            if len(data)!=item.file_size:raise ValueError('Invalid ZIP size')
            entries.append((name,data))
    return canonical_files(entries,kind)


def unpack_artifact(raw):
    if len(raw)>MAX_ARTIFACT:raise ValueError('Artifact too large')
    m=json.loads(raw)
    if set(m)!={'version','files'} or m['version']!=1 or not isinstance(m['files'],list):raise ValueError('Invalid artifact')
    entries=[]
    for f in m['files']:
        if not isinstance(f,dict) or set(f)!={'path','data','sha256'}:raise ValueError('Invalid file manifest')
        data=base64.b64decode(f['data'],validate=True)
        if hashlib.sha256(data).hexdigest()!=f['sha256']:raise ValueError('File digest mismatch')
        entries.append((f['path'],data))
    # Canonical serialization rejects duplicate paths, ambiguity and extra fields.
    if canonical_files(entries)!=raw:raise ValueError('Noncanonical artifact')
    return entries


def github_repo(value):
    u=urlsplit(value)
    if u.scheme!='https' or u.netloc!='github.com' or u.query or u.fragment or not re.fullmatch(r'/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}',u.path):
        raise ValueError('Use a public https://github.com/owner/repository URL')
    path=u.path.removesuffix('.git')
    if path.split('/')[-1] in {'.','..'}:raise ValueError('Invalid repository')
    return 'https://github.com'+path


def branch_ref(value):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,99}',value) or '..' in value or '//' in value or value.endswith(('/','.lock','.')):
        raise ValueError('Use a branch name, such as main')
    return value


def github_artifact(repository,branch,kind=None):
    repository=github_repo(repository);branch=branch_ref(branch)
    host='codeload.github.com'
    addresses=sorted({i[4][0] for i in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)})
    if not addresses or any((not ipaddress.ip_address(a).is_global or ipaddress.ip_address(a).is_multicast) for a in addresses):raise ValueError('Public repository address required')
    address=addresses[0]
    if ':' in address:address='['+address+']'
    url='https://'+host+urlsplit(repository).path+'/zip/refs/heads/'+branch
    with tempfile.TemporaryFile() as output:
        result=subprocess.run(['/usr/bin/curl','--disable','--silent','--fail','--noproxy','*','--proto','=https','--tlsv1.2',
            '--resolve',host+':443:'+address,'--max-time','45','--connect-timeout','8','--max-filesize',str(MAX_ZIP),url],
            stdout=output,stderr=subprocess.DEVNULL,timeout=50,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_ZIP,MAX_ZIP)),env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent'})
        if result.returncode:raise ValueError('Public GitHub branch could not be fetched within limits')
        output.seek(0);raw=output.read(MAX_ZIP+1)
    return zip_artifact(raw,strip_root=True,kind=kind)




def publish_artifact(identifier,raw,spool=None):
    if str(UUID(identifier))!=identifier:raise ValueError('Invalid artifact UUID')
    target=Path(spool) if spool is not None else SPOOL
    target.mkdir(mode=0o700,exist_ok=True)
    fd=os.open(target/(identifier+'.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()


def discard_artifact(identifier,spool=None):
    """Remove one sealed artifact. Used when a release is rolled back or GC'd.

    The spool is owned by the control API user; unlinking needs no helper. A
    non-UUID name is refused so a caller cannot expand the deletion surface.
    """
    if str(UUID(str(identifier)))!=str(identifier):raise ValueError('Invalid artifact UUID')
    target=Path(spool) if spool is not None else SPOOL
    path=target/(str(identifier)+'.json')
    if path.is_symlink():raise ValueError('Artifact path is not a regular file')
    try:path.unlink()
    except FileNotFoundError:return False
    return True
