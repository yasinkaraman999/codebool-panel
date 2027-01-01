"""Server-Timing header + slow request log (no database needed)."""
import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

import browser


def _app():
    app = FastAPI()
    browser.install_browser(app, connect=None, login=None, logout=None,
                            authenticate=lambda: None, Login=None)

    @app.get('/items/{item_id}')
    def item(item_id: str):
        return {'ok': True}
    return app


def test_every_response_carries_server_timing():
    client = TestClient(_app(), base_url='http://127.0.0.1:18880')
    response = client.get('/items/abc')
    assert response.status_code == 200
    value = response.headers['server-timing']
    assert value.startswith('app;dur=') and float(value.split('=', 1)[1]) >= 0
    assert response.headers['cache-control'] == 'no-store'


def test_slow_requests_are_logged_by_route_template(monkeypatch, caplog):
    monkeypatch.setattr(browser, 'SLOW_REQUEST_MS', 0.0)
    client = TestClient(_app(), base_url='http://127.0.0.1:18880')
    with caplog.at_level(logging.WARNING, logger='control.timing'):
        client.get('/items/private-id?secret=value')
    messages = [r.getMessage() for r in caplog.records if r.name == 'control.timing']
    assert messages and messages[0].startswith('slow request GET /items/{item_id} ')
    assert 'secret' not in messages[0] and 'private-id' not in messages[0]
