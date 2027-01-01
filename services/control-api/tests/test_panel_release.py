import json

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

import panel_release as rules
import panel_release_api as pr

NOTE = {'version': '1.0.0', 'date': '2027-01-02', 'added': ['a']}


def test_shipped_file_is_valid():
    assert rules.parse_releases(pr.FILE.read_text(encoding='utf-8'))


@pytest.mark.parametrize('data', [
    [], {}, ['x'], [{**NOTE, 'version': '1.0'}], [{**NOTE, 'version': '1.0.0\n'}], [{**NOTE, 'version': '01.0.0'}],
    [{**NOTE, 'version': None}], [{**NOTE, 'date': '2.1.2027'}], [{**NOTE, 'added': []}],
    [{**NOTE, 'added': ['']}], [{**NOTE, 'added': 'a'}], [NOTE, NOTE], [{**NOTE, 'version': '1.9.0'}, {**NOTE, 'version': '1.10.0'}],
])
def test_bad_files_are_refused(data):
    with pytest.raises(ValueError):
        rules.parse_releases(json.dumps(data))


def test_versions_compare_as_numbers():
    assert rules.version_key('1.10.0') > rules.version_key('1.9.9')


def test_only_the_superadmin_reads_it():
    app, role = FastAPI(), {'role': 'superadmin'}

    def superadmin(user):
        if user['role'] != 'superadmin':
            raise HTTPException(403)
    pr.install_panel_release(app, lambda: role, superadmin)
    client = TestClient(app)
    body = client.get('/system/panel/releases').json()
    assert body['version'] == body['releases'][0]['version'] == app.state.panel_version
    for other in ('reseller', 'customer'):
        role['role'] = other
        assert client.get('/system/panel/releases').status_code == 403


def test_new_version_comes_from_the_checked_file(tmp_path):
    app, found = FastAPI(), tmp_path / 'available.json'
    pr.install_panel_release(app, lambda: {'role': 'superadmin'}, lambda user: None, available=found)
    get = TestClient(app).get
    assert get('/system/panel/releases').json()['latest'] is None
    own = app.state.panel_version
    found.write_text(json.dumps({'checked': 'x', 'ok': True, 'releases': [{**NOTE, 'version': '99.0.0', 'reboot': True}, {**NOTE, 'version': own}]}))
    body = get('/system/panel/releases').json()
    assert (body['latest'], body['version'], body['reboot']) == ('99.0.0', own, True)
    assert [r['version'] for r in body['releases']].count(own) == 1
    for broken in ('{', '[]', '{"releases": [1]}', json.dumps({'ok': True, 'releases': [{**NOTE, 'version': own}]})):
        found.write_text(broken)
        assert get('/system/panel/releases').json()['latest'] is None


def test_manifest_must_agree_with_itself():
    good = {'format': 1, 'version': '1.0.0', 'file': 'codebool-panel-1.0.0.tar.gz', 'size': 5, 'sha256': 'a' * 64, 'releases': [NOTE]}
    assert rules.parse_manifest(json.dumps(good))['size'] == 5
    for change in ({'format': 2}, {'version': '1.0.1'}, {'file': '../x'}, {'size': 0}, {'size': True}, {'size': 10 ** 12}, {'sha256': 'z'}, {'releases': []}):
        with pytest.raises(ValueError):
            rules.parse_manifest(json.dumps({**good, **change}))
