import base64
import hashlib
import io
import json
from pathlib import Path
import stat
import zipfile
import pytest
import deployment as d


def archive(entries):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for name,data in entries:z.writestr(name,data)
    return out.getvalue()


def test_roundtrip_and_case_directory():
    raw=d.zip_artifact(archive([('index.php',b'<?php echo 42;'),('public/a.txt',b'a')]))
    assert dict(d.unpack_artifact(raw))['public/a.txt']==b'a'
    with pytest.raises(ValueError):d.zip_artifact(archive([('Public/a',b'a'),('public/b',b'b')]))

@pytest.mark.parametrize('name',['../outside','/absolute','C:/windows','foo\\bar','a/../b','a//b','a/.git/config','A./x','a\x00b','a:b','a\nb'])
def test_bad_paths(name):
    # Python ZIP writing truncates NUL names; exercise manifest validator directly.
    with pytest.raises(ValueError):d.canonical_files([(name,b'payload')])

@pytest.mark.parametrize('mode',[stat.S_IFLNK|0o777,stat.S_IFIFO|0o644,stat.S_IFSOCK|0o600,stat.S_IFCHR|0o600,stat.S_IFBLK|0o600])
def test_special_file_zip(mode):
    i=zipfile.ZipInfo('danger');i.create_system=3;i.external_attr=mode<<16
    with pytest.raises(ValueError):d.zip_artifact(archive([(i,b'outside')]))

@pytest.mark.parametrize('entries',[[('a',b'x'),('a',b'y')],[('A',b'x'),('a',b'y')],[('a',b'x'),('a/b',b'y')],[('a/b',b'x'),('A',b'y')]])
def test_collisions(entries):
    with pytest.raises(ValueError):d.zip_artifact(archive(entries))


def test_bomb_and_limits(monkeypatch):
    with pytest.raises(ValueError):d.zip_artifact(archive([('bomb',b'x'*2_000_000)]))
    monkeypatch.setattr(d,'MAX_FILES',2)
    with pytest.raises(ValueError):d.zip_artifact(archive([('a',b''),('b',b''),('c',b'')]))


def test_digest_and_noncanonical_rejected():
    raw=d.canonical_files([('a',b'a')]);value=json.loads(raw);value['files'][0]['sha256']='0'*64
    with pytest.raises(ValueError):d.unpack_artifact(json.dumps(value).encode())
    with pytest.raises(ValueError):d.unpack_artifact(raw+b' ')

@pytest.mark.parametrize('url',['http://github.com/a/b','https://github.com.evil/a/b','https://user:token@github.com/a/b','https://github.com:443/a/b','https://127.0.0.1/a/b','file:///tmp/repo','ssh://github.com/a/b','https://github.com/a/b?token=x','https://github.com/a/../b','https://github.com/a/b#main','https://github.com/a/-x.git/'])
def test_github_url_denied(url):
    with pytest.raises(ValueError):d.github_repo(url)

@pytest.mark.parametrize('ref',['--upload-pack=x','main~1','main;id','HEAD:foo','../main','refs//main','main.lock','main\n'])
def test_bad_ref(ref):
    with pytest.raises(ValueError):d.branch_ref(ref)


def test_github_pin_no_redirect_and_private_denial(monkeypatch):
    monkeypatch.setattr(d.socket,'getaddrinfo',lambda *a,**k:[(0,0,0,'',('127.0.0.1',443))])
    with pytest.raises(ValueError):d.github_artifact('https://github.com/a/b','main')
    monkeypatch.setattr(d.socket,'getaddrinfo',lambda *a,**k:[(0,0,0,'',('140.82.116.10',443))])
    def run(args,**kwargs):
        assert '--resolve' in args and 'codeload.github.com:443:140.82.116.10' in args
        assert '--location' not in args and '--disable' in args and kwargs['preexec_fn']
        kwargs['stdout'].write(archive([('repo-main/index.php',b'<?php echo 42;')]))
        return type('Result',(),{'returncode':0})()
    monkeypatch.setattr(d.subprocess,'run',run)
    assert dict(d.unpack_artifact(d.github_artifact('https://github.com/a/b','main')))['index.php'].startswith(b'<?php')
