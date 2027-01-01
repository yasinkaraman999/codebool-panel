"""Unit-test fixed recovery/sandbox logic; trusted installed import is live-verified."""
import ast
import json
from pathlib import Path
import subprocess
import sys
import types
from uuid import UUID,uuid4
import pytest
import deployment
import site_helper


@pytest.fixture
def helper(monkeypatch):
    path=Path(__file__).parents[1]/'release_helper.py'
    tree=ast.parse(path.read_text())
    # Replace only installation-specific trusted module loading with the same
    # reviewed source modules; no production helper/environment bypass is added.
    tree.body=[n for n in tree.body if not isinstance(n,ast.For)]
    module=types.ModuleType('release_under_test')
    module.__dict__.update(site_helper=site_helper,deployment=deployment)
    exec(compile(tree,str(path),'exec'),module.__dict__)
    return module

def test_depth_and_implicit_nodes():
    with pytest.raises(ValueError,match='depth'):deployment.canonical_files([('/'.join(['a']*17),b'')])
    entries=[('/'.join([str(i)]+['d']*15),b'') for i in range(250)]
    with pytest.raises(ValueError,match='node budget'):deployment.canonical_files(entries)


@pytest.fixture
def failing_deploy(helper,monkeypatch,tmp_path):
    """deploy() up to a failed health probe; returns (run, journal path, recover calls)."""
    h=helper;sid,rid=str(uuid4()),str(uuid4());recovered=[];ran=[]
    site={'id':sid,'domain':'app.example.net','kind':'php','profile':'micro','owner_id':str(uuid4()),'container_ram_mb':512,'container_cpu_millis':1000}
    monkeypatch.setattr(h,'ROOT',tmp_path/'releases');monkeypatch.setattr(h.s,'JOURNALS',tmp_path)
    monkeypatch.setattr(h.s,'trusted',lambda p:None);monkeypatch.setattr(h.s,'atomic',lambda p,c,*a:Path(p).write_text(c))
    monkeypatch.setattr(h.s,'verify_site',lambda *a:None)
    monkeypatch.setattr(h.pwd,'getpwnam',lambda n:types.SimpleNamespace(pw_gid=0));monkeypatch.setattr(h.os,'chown',lambda *a:None)
    monkeypatch.setattr(h,'manifest',lambda i:{'release':rid,'source':'zip','site':site,'config':{'install':False,'build':False,'start':'server','health_path':'/'}})
    monkeypatch.setattr(h,'snapshot',lambda m:[('index.php',b'x')])
    monkeypatch.setattr(h.s,'command',lambda argv,*a:ran.append(argv) or '')
    monkeypatch.setattr(h,'php_text',lambda *a:('old','new'));monkeypatch.setattr(h,'install_php',lambda m,text:ran.append(text))
    monkeypatch.setattr(h,'health',lambda *a:(_ for _ in ()).throw(RuntimeError('Readiness failed')))
    monkeypatch.setattr(h,'recover',lambda m,state,journal:recovered.append(state['pending']))
    return types.SimpleNamespace(run=lambda:h.deploy(rid),journal=tmp_path/(sid+'.json'),site=site,recovered=recovered,ran=ran)


@pytest.mark.parametrize('field',['id','domain','kind','profile','owner_id'])
def test_deploy_binding_keeps_identity_strict(failing_deploy,field):
    f=failing_deploy
    f.journal.write_text(json.dumps({'manifest':{**f.site,field:'other'},'stage':'deployed'}))
    with pytest.raises(RuntimeError,match='binding mismatch'):f.run()


def test_a_failed_health_check_puts_the_old_release_back(failing_deploy):
    f=failing_deploy
    f.journal.write_text(json.dumps({'manifest':f.site,'stage':'ready'}))
    with pytest.raises(RuntimeError,match='Readiness failed'):f.run()
    assert f.ran==['new'] and [p['old_vhost'] for p in f.recovered]==['old']


def test_release_keeps_the_working_directory(helper, tmp_path, monkeypatch):
    """Publishing a release moves root to the release's own public folder."""
    import php_hardening_core as core
    release = helper
    site = {'id': '11111111-1111-4111-8111-111111111111', 'domain': 'app.test'}
    text = core.ensure_vhost_guard(
        'server {\n  root /home/ks1/htdocs/app.test/public; # katman-workdir /public\n}\n')
    vhost = tmp_path / 'app.test.conf'
    vhost.write_text(text)
    real = release.Path
    monkeypatch.setattr(release, 'Path', lambda *a: tmp_path if a == ('/etc/nginx/sites-enabled',) else real(*a))
    monkeypatch.setattr(release.s, 'trusted', lambda p: None)
    new = tmp_path / 'rel'
    new.mkdir()
    with pytest.raises(RuntimeError):
        release.php_text({'site': site}, new, 'ks1')
    (new / 'public').mkdir()
    _, updated = release.php_text({'site': site}, new, 'ks1')
    assert f'root {new}/public; # katman-workdir /public' in updated
    assert core.parse_vhost_root(updated) == str(new)
    assert core.vhost_guard_current(updated)
