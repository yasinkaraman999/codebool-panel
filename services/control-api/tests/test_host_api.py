"""Services and the security overview."""
import security_overview_api
from tests.test_notifications_api import nt  # noqa: F401


class Helper:
    def __init__(self):
        self.calls = []

    def __call__(self, verb, payload=None):
        self.calls.append((verb, payload))
        if verb == 'act' and payload['service'] == 'yok':
            return {'status': 'error', 'code': 'invalid', 'message': 'Bu servis için bu işlem yok'}
        return {'status': 'ok', 'services': [], 'log': 'x', 'detached': False}


def test_services(nt):  # noqa: F811
    client, root = nt[0], nt[1]
    client.app.state.host_helper = Helper()
    assert client.post('/admin/host/services/nginx', headers=root, json={'action': 'reload'}).status_code == 200
    assert client.post('/admin/host/services/nginx', headers=root, json={'action': 'stop'}).status_code == 422
    assert client.post('/admin/host/services/yok', headers=root, json={'action': 'restart'}).status_code == 422


def test_overview_scores_what_is_open(nt, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(security_overview_api, 'SNAPSHOTS', tmp_path)
    client, root, dsn = nt[0], nt[1], nt[2]
    client.app.state.system_updates = lambda: {'checks': [
        {'id': 'firewall', 'label': 'Güvenlik duvarı', 'status': 'bad', 'detail': 'x'},
        {'id': 'reboot', 'label': 'Yeniden başlatma', 'status': 'ok', 'detail': 'x'}]}
    client.app.state.waf_mode = lambda: 'active'
    data = client.get('/admin/security/overview', headers=root)
    assert data.status_code == 200, data.text
    data = data.json()
    found = {item['id']: item for item in data['findings']}
    assert found['host_firewall']['weight'] == 25 and found['admin_2fa']['status'] == 'bad' and found['backup']['status'] == 'bad'
    assert found['waf']['status'] == 'ok' and found['malware']['status'] == 'unknown' and found['malware']['weight'] == 0
    assert data['score'] == max(0, 100 - sum(item['weight'] for item in data['findings']))
    assert data['findings'][0]['id'] == 'host_firewall'
    client.app.state.system_updates = lambda: 1 / 0
    assert client.get('/admin/security/overview', headers=root).status_code == 200
    login = client.post('/auth/login', json={'username': 'ayse', 'password': __import__('tests.test_notifications_api', fromlist=['PW']).PW})
    other = {'Authorization': 'Bearer ' + login.json()['access_token']}
    for path in ('/admin/security/overview', '/admin/host/services', '/admin/firewall', '/admin/firewall/log', '/admin/panel-access'):
        assert client.get(path, headers=other).status_code == 403, path
