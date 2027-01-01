"""Storage endpoints: the row carries what visible_site() needs (no PostgreSQL)."""
import re
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from storage_api import install_storage

ROW = {'id': 'a' * 8, 'domain': 'a.test', 'kind': 'php', 'profile': 'micro', 'state': 'ready',
       'subscription_id': None, 'owner_id': 'cust-a', 'reseller_id': 'res-a',
       'bytes': 5, 'files': 1, 'quota_mb': 512, 'measured_at': datetime.now(timezone.utc)}


class FakeDB:
    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def execute(self, sql, params=None):
        # Return only the columns the query really selects.
        columns = re.findall(r'\b(?:s|st|u)\.(\w+)', sql.split(' FROM ')[0])
        # Measured now: an older value (> 60 s) would trigger a new measurement.
        row = dict(ROW, measured_at=datetime.now(timezone.utc))
        self.row = {name: row[name] for name in columns}
        return self

    def fetchone(self):
        return self.row


def visible_site(user, site):     # same rule as app.py
    if user['role'] == 'customer':
        return site['owner_id'] == user['id']
    return site.get('reseller_id') == user['id']


@pytest.mark.parametrize('user,expected', [
    ({'id': 'cust-a', 'role': 'customer'}, 200), ({'id': 'res-a', 'role': 'reseller'}, 200),
    ({'id': 'cust-b', 'role': 'customer'}, 404), ({'id': 'res-b', 'role': 'reseller'}, 404)])
def test_storage_visibility_by_role(user, expected):
    app = FastAPI()
    install_storage(app, FakeDB, lambda: user, visible_site)
    client = TestClient(app, raise_server_exceptions=False)
    response = client.get('/sites/' + ROW['id'] + '/storage')
    assert response.status_code == expected
    if expected == 200:
        assert response.json()['bytes'] == 5
