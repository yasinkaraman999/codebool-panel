"""``ops/cloudpanel-git`` security and helper contract tests.

The helper is a dash-named executable; it is loaded with SourceFileLoader. All
tests run unprivileged with ``CONTROL_UID``/``CONTROL_GID`` pointed at the
current user, so the ownership checks are exercised without root.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import stat
import tarfile
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
LOADER = importlib.machinery.SourceFileLoader(
    'cloudpanel_git_helper', str(ROOT / 'ops' / 'cloudpanel-git'))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
HELPER = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(HELPER)

SITE = 'aaaaaaaa-1111-4111-8111-111111111111'
RELEASE = 'bbbbbbbb-2222-4222-8222-222222222222'


def spec(**overrides):
    data = {
        'release_id': RELEASE, 'site_id': SITE, 'kind': 'php',
        'provider': 'github', 'repo_url': 'https://github.com/acme/app',
        'branch': 'main', 'ref': 'main', 'auth': 'none', 'build_cmd': [],
    }
    data.update(overrides)
    return data


def secret_file(tmp_path, name='token', value='ghp_secret12345678', mode=0o600):
    root = tmp_path / 'secrets'
    root.mkdir()
    site = root / SITE
    site.mkdir(mode=0o700)
    target = site / name
    target.write_text(value)
    target.chmod(mode)
    return root, target


def make_tar(entries, root='repo', link=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        for name, data in entries:
            info = tarfile.TarInfo(root + '/' + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(root + '/' + link[0])
            info.type = tarfile.SYMTYPE
            info.linkname = link[1]
            archive.addfile(info)
    buffer.seek(0)
    return buffer


def tar_file(tmp_path, entries, root='repo', link=None):
    target = tmp_path / 'source.tar.gz'
    target.write_bytes(make_tar(entries, root, link).read())
    return target


# --------------------------------------------------------------- repo/ref rules


def test_github_repo_is_canonicalised():
    assert HELPER.normalize_repo('github', 'https://github.com/acme/app.git') == \
        'https://github.com/acme/app'


def test_gitlab_subgroup_is_accepted():
    assert HELPER.normalize_repo('gitlab', 'https://gitlab.com/a/b/c') == \
        'https://gitlab.com/a/b/c'


@pytest.mark.parametrize('provider,url', [
    ('github', 'http://github.com/acme/app'),
    ('github', 'https://gitlab.com/acme/app'),
    ('github', 'https://github.com/acme'),
    ('github', 'https://github.com/a/b/c'),
    ('github', 'https://user:pass@github.com/acme/app'),
    ('github', 'https://github.com:443/acme/app'),
    ('github', 'https://github.com/acme/app?x=1'),
    ('gitlab', 'https://gitlab.com/a/../b'),
    ('gitlab', 'https://gitlab.com/%61/b'),
])
def test_repo_rejects_unsafe_shapes(provider, url):
    with pytest.raises(HELPER.GitError):
        HELPER.normalize_repo(provider, url)


@pytest.mark.parametrize('ref', ['main', 'release/1', 'v1.0', 'abcdef1'])
def test_ref_accepts_safe_values(ref):
    assert HELPER.validate_ref(ref) == ref


@pytest.mark.parametrize('ref', ['../main', 'a..b', 'a//b', '-x', ''])
def test_ref_rejects_unsafe_values(ref):
    with pytest.raises(HELPER.GitError):
        HELPER.validate_ref(ref)


# ----------------------------------------------------------------- build policy


@pytest.mark.parametrize('argv', [
    ['npm', 'run', 'build'], ['pnpm', 'install'], ['yarn', 'build'],
    ['composer', 'install', '--no-dev'], ['pip', 'install', '-r', 'r.txt'],
    ['dotnet', 'publish', '-c', 'Release'],
])
def test_build_allow_list_accepts(argv):
    assert HELPER.validate_build_cmd(argv) == [argv]


@pytest.mark.parametrize('argv', [
    ['sh', '-c', 'id'], ['bash', '-c', 'id'], ['node', 'x.js'],
    ['npm', '/etc/passwd'], ['npm', '..'], ['npm', 'run', 'a;b'],
    ['npm', 'run', 'a b'], ['npm', 'run', 'x\ny'], 'npm run build', [1],
])
def test_build_allow_list_rejects(argv):
    with pytest.raises(HELPER.GitError):
        HELPER.validate_build_cmd(argv)


def test_empty_build_command_is_noop():
    assert HELPER.validate_build_cmd([]) == []


# --------------------------------------------------------------- spec validation


def test_spec_requires_all_fields():
    data = spec()
    data.pop('kind')
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(data)


def test_spec_rejects_unknown_fields():
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec({**spec(), 'path': '/etc'})


def test_spec_rejects_invalid_uuid():
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(spec(release_id='not-a-uuid'))


def test_token_spec_requires_secret_file(tmp_path, monkeypatch):
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', tmp_path / 'secrets')
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(spec(auth='token'))


def test_token_spec_accepts_owner_only_file(tmp_path, monkeypatch):
    root, target = secret_file(tmp_path)
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', root)
    # The helper compares the file owner to the control API account when it
    # exists on the host; pin it to the current test user for hermetic runs.
    monkeypatch.setattr(HELPER, 'CONTROL_UID', str(os.getuid()))
    monkeypatch.setattr(HELPER, 'CONTROL_GID', str(os.getgid()))
    result = HELPER.validate_spec(spec(auth='token', token_path=str(target)))
    assert result['token_path'] == str(target)


def test_token_spec_rejects_world_readable_file(tmp_path, monkeypatch):
    root, target = secret_file(tmp_path, mode=0o644)
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', root)
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(spec(auth='token', token_path=str(target)))


def test_token_spec_rejects_path_outside_root(tmp_path, monkeypatch):
    root, _ = secret_file(tmp_path)
    outside = tmp_path / 'token'
    outside.write_text('secret')
    outside.chmod(0o600)
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', root)
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(spec(auth='token', token_path=str(outside)))


def test_anonymous_spec_rejects_secret_path(tmp_path, monkeypatch):
    root, target = secret_file(tmp_path)
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', root)
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(spec(auth='none', token_path=str(target)))


# --------------------------------------------------------------------- redaction


def test_redact_hides_tokens_and_urls():
    text = 'token=abc123 https://user:pass@example.test/x \x1b[31mred\x1b[0m'
    cleaned = HELPER.redact(text)
    assert 'abc123' not in cleaned
    assert '[redacted]' in cleaned
    assert 'user:pass' not in cleaned
    assert '\x1b' not in cleaned


# --------------------------------------------------------------- provider URLs


def test_github_tarball_url_quotes_ref():
    url = HELPER.tarball_url('github', ['acme', 'app'], 'feature/x')
    assert url == 'https://api.github.com/repos/acme/app/tarball/feature%2Fx'


def test_gitlab_tarball_url_encodes_project_and_ref():
    url = HELPER.tarball_url('gitlab', ['team', 'sub', 'app'], 'main')
    assert 'projects/team%2Fsub%2Fapp' in url
    assert 'sha=main' in url


def test_commit_urls_are_provider_specific():
    assert 'commits/main' in HELPER.commit_url('github', ['a', 'b'], 'main')
    assert 'repository/commits/main' in HELPER.commit_url('gitlab', ['a', 'b'], 'main')


def test_commit_meta_github_and_gitlab():
    assert HELPER.commit_meta('github', {'sha': 'abcd1234', 'commit': {'message': 'hi\nthere'}}) == \
        ('abcd1234', 'hi')
    assert HELPER.commit_meta('gitlab', {'id': 'abcd1234', 'message': 'hello'}) == \
        ('abcd1234', 'hello')


def test_commit_meta_rejects_non_sha():
    assert HELPER.commit_meta('github', {'sha': 'nope', 'commit': {'message': 'x'}}) == (None, 'x')


# ------------------------------------------------------------------ tar handling


def test_tar_entries_extracts_root_stripped_files(tmp_path):
    archive = tar_file(tmp_path, [('index.php', b'<?php echo 1;'),
                                  ('assets/app.js', b'console.log(1)')])
    entries = dict(HELPER.tar_entries(archive))
    assert entries == {'index.php': b'<?php echo 1;', 'assets/app.js': b'console.log(1)'}


def test_tar_entries_rejects_path_traversal(tmp_path):
    archive = tar_file(tmp_path, [('../escape', b'x')])
    with pytest.raises(HELPER.GitError):
        HELPER.tar_entries(archive)


def test_tar_entries_rejects_symlink(tmp_path):
    archive = tar_file(tmp_path, [('index.php', b'x')], link=('link', '/etc/passwd'))
    with pytest.raises(HELPER.GitError):
        HELPER.tar_entries(archive)


def test_tar_entries_rejects_multiple_roots(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
        for name in ('a/one', 'b/two'):
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b'x'))
    buffer.seek(0)
    target = tmp_path / 'two.tar.gz'
    target.write_bytes(buffer.read())
    with pytest.raises(HELPER.GitError):
        HELPER.tar_entries(target)


def test_tar_entries_enforces_per_file_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(HELPER, 'MAX_FILE', 2)
    archive = tar_file(tmp_path, [('index.php', b'12345')])
    with pytest.raises(HELPER.GitError):
        HELPER.tar_entries(archive)


# ------------------------------------------------------------------ tree entries


def test_tree_entries_skips_git_and_reads_files(tmp_path):
    work = tmp_path / 'repo'
    (work / '.git').mkdir(parents=True)
    (work / '.git' / 'config').write_text('x')
    (work / 'server.mjs').write_text('ok')
    entries = dict(HELPER.tree_entries(work))
    assert entries == {'server.mjs': b'ok'}


def test_tree_entries_rejects_symlink(tmp_path):
    work = tmp_path / 'repo'
    work.mkdir()
    (work / 'link').symlink_to('/etc/passwd')
    with pytest.raises(HELPER.GitError):
        HELPER.tree_entries(work)


def test_tree_entries_enforces_total_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(HELPER, 'MAX_TOTAL', 3)
    work = tmp_path / 'repo'
    work.mkdir()
    (work / 'a').write_bytes(b'ab')
    (work / 'b').write_bytes(b'cd')
    with pytest.raises(HELPER.GitError):
        HELPER.tree_entries(work)


def test_materialize_preserves_content_and_ownership(tmp_path):
    root = tmp_path / 'src'
    result = HELPER.materialize([('index.php', b'<?php')], root, os.getuid(), os.getgid())
    assert result == root and (root / 'index.php').read_bytes() == b'<?php'
    assert stat.S_IMODE((root / 'index.php').stat().st_mode) == 0o600


# ----------------------------------------------------------------- artifact write


@pytest.fixture
def artifact_env(tmp_path, monkeypatch):
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    monkeypatch.setattr(HELPER, 'SPOOL', spool)
    monkeypatch.setattr(HELPER, 'API_DIR', ROOT / 'services' / 'control-api')
    monkeypatch.setattr(HELPER, 'CONTROL_UID', str(os.getuid()))
    monkeypatch.setattr(HELPER, 'CONTROL_GID', str(os.getgid()))
    return spool


def test_write_artifact_is_owner_only_and_canonical(artifact_env):
    target, digest = HELPER.write_artifact(RELEASE, [('index.php', b'<?php echo 1;')], 'php')
    assert target == artifact_env / (RELEASE + '.json')
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert len(digest) == 64
    payload = json.loads(target.read_text())
    assert payload['files'][0]['path'] == 'index.php'


def test_write_artifact_rejects_invalid_release(artifact_env):
    with pytest.raises(HELPER.GitError):
        HELPER.write_artifact('../escape', [('index.php', b'x')], 'php')


def test_write_artifact_rejects_unsafe_path(artifact_env):
    with pytest.raises(HELPER.GitError):
        HELPER.write_artifact(RELEASE, [('../escape', b'x')], 'php')


# ------------------------------------------------------------------------ locks


def test_site_lock_is_exclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(HELPER, 'LOCK_DIR', tmp_path / 'lock')
    first = HELPER.site_lock(SITE)
    try:
        with pytest.raises(HELPER.GitError):
            HELPER.site_lock(SITE)
    finally:
        os.close(first)


def test_lock_name_uses_site_id(tmp_path, monkeypatch):
    monkeypatch.setattr(HELPER, 'LOCK_DIR', tmp_path / 'lock')
    handle = HELPER.site_lock(SITE)
    os.close(handle)
    assert (tmp_path / 'lock' / ('cloudpanel-git-' + SITE + '.lock')).exists()


# ----------------------------------------------------------------- curl config


def test_curl_config_is_owner_only_and_contains_header(tmp_path):
    config = HELPER._curl_config(tmp_path, 'https://api.github.com/x',
                                 tmp_path / 'out',
                                 [('Authorization', 'Bearer SECRET123')])
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    text = config.read_text()
    assert 'Authorization: Bearer SECRET123' in text
    assert 'proto = "=https"' in text


def test_curl_argv_never_contains_the_token(tmp_path, monkeypatch):
    captured = {}
    output = tmp_path / 'out'

    def fake_run(args, **kwargs):
        captured['args'] = args
        output.write_bytes(b'x')
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(HELPER.subprocess, 'run', fake_run)
    HELPER._curl(tmp_path, 'https://api.github.com/x', output,
                 [('Authorization', 'Bearer SUPERSECRET')])
    joined = ' '.join(captured['args'])
    assert 'SUPERSECRET' not in joined
    assert '--config' in captured['args']


# ----------------------------------------------------------------------- main


def test_main_rejects_unknown_verb(monkeypatch):
    monkeypatch.setenv('CLOUDPANEL_GIT_ALLOW_NONROOT', '1')
    monkeypatch.setattr(HELPER.sys, 'argv', ['cloudpanel-git', 'run', RELEASE])
    monkeypatch.setattr(HELPER.sys, 'stdin', types.SimpleNamespace(
        buffer=io.BytesIO(b'{}')))
    assert HELPER.main() == 1


def test_main_rejects_invalid_release(monkeypatch):
    monkeypatch.setenv('CLOUDPANEL_GIT_ALLOW_NONROOT', '1')
    monkeypatch.setattr(HELPER.sys, 'argv', ['cloudpanel-git', 'fetch', '../x'])
    monkeypatch.setattr(HELPER.sys, 'stdin', types.SimpleNamespace(
        buffer=io.BytesIO(b'{}')))
    assert HELPER.main() == 1


def test_secret_file_owner_must_match_control_account(tmp_path, monkeypatch):
    root, target = secret_file(tmp_path)
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', root)
    monkeypatch.setattr(HELPER, 'control_identity', lambda: (os.getuid() + 1, os.getgid()))
    with pytest.raises(HELPER.GitError):
        HELPER.validate_spec(spec(auth='token', token_path=str(target)))


def test_fetch_publishes_artifact_end_to_end(tmp_path, monkeypatch):
    root, target = secret_file(tmp_path)
    workroot = tmp_path / 'work'
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    monkeypatch.setattr(HELPER, 'SECRET_ROOT', root)
    monkeypatch.setattr(HELPER, 'WORKROOT', workroot)
    monkeypatch.setattr(HELPER, 'SPOOL', spool)
    monkeypatch.setattr(HELPER, 'API_DIR', ROOT / 'services' / 'control-api')
    monkeypatch.setattr(HELPER, 'CONTROL_UID', str(os.getuid()))
    monkeypatch.setattr(HELPER, 'CONTROL_GID', str(os.getgid()))
    monkeypatch.setattr(HELPER, 'NO_RUNUSER', True)
    payload = HELPER.validate_spec(
        spec(auth='token', token_path=str(target), build_cmd=[]))

    def fake_curl(directory, url, output, headers, timeout=HELPER.FETCH_TIMEOUT):
        if 'tarball' in url:
            output.write_bytes(make_tar([('index.php', b'<?php echo 1;')]).read())
        else:
            output.write_text(json.dumps({'sha': 'abcdef1234',
                                          'commit': {'message': 'initial'}}))
        return output

    monkeypatch.setattr(HELPER, '_curl', fake_curl)
    report = HELPER.fetch(payload)
    assert report['status'] == 'ok'
    assert report['commit_sha'] == 'abcdef1234'
    artifact = Path(report['artifact'])
    assert artifact == spool / (RELEASE + '.json')
    assert artifact.exists()
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600


# ------------------------------------------------------------ build timeouts

def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_build_timeout_kills_the_whole_process_group(tmp_path, monkeypatch):
    pidfile = tmp_path / 'child.pid'
    # The forked grandchild is what a real npm/node build leaves behind.
    command = ['/bin/sh', '-c',
               'sleep 300 & echo $! > %s; wait' % pidfile]
    monkeypatch.setattr(HELPER, 'BUILD_TIMEOUT', 1)
    monkeypatch.setattr(HELPER, 'NO_RUNUSER', True)
    with pytest.raises(HELPER.GitError) as caught:
        HELPER.run_build(tmp_path, [command], 'ks' + 'a' * 18)
    assert 'budget' in str(caught.value)
    deadline = time.time() + 5
    while time.time() < deadline and not pidfile.exists():
        time.sleep(0.05)
    child = int(pidfile.read_text().strip())
    # A killed orphan stays visible until init reaps it; give a busy host a moment.
    deadline = time.time() + 5
    while time.time() < deadline and _pid_alive(child):
        time.sleep(0.05)
    assert not _pid_alive(child)


def test_sweep_workspaces_removes_only_stale_directories(tmp_path):
    stale = tmp_path / 'fetch-old'
    stale.mkdir()
    (stale / 'file').write_text('x')
    fresh = tmp_path / 'fetch-new'
    fresh.mkdir()
    other = tmp_path / 'keep-me'
    other.mkdir()
    ancient = time.time() - 10000
    os.utime(stale, (ancient, ancient))
    assert HELPER.sweep_workspaces(tmp_path, max_age=3600) == 1
    assert not stale.exists() and fresh.exists() and other.exists()


def test_sweep_workspaces_skips_symlinks(tmp_path):
    target = tmp_path / 'target'
    target.mkdir()
    link = tmp_path / 'fetch-link'
    link.symlink_to(target)
    ancient = time.time() - 10000
    os.utime(link, (ancient, ancient), follow_symlinks=False)
    assert HELPER.sweep_workspaces(tmp_path, max_age=3600) == 0
    assert target.exists()
