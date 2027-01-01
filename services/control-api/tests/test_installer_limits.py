"""WordPress staging passes the same limits as the domain route, on a real
PostgreSQL schema (the installers of a new site: test_php_apps_api.py)."""
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

import wordpress_api
from database import connect
from tests.test_subscription_api import create_sub, settle, subs  # noqa: F401


@pytest.fixture
def ready(subs, monkeypatch):
    client, headers, dsn, _ = subs
    monkeypatch.setenv('CONTROL_ADMISSION_RAM_MB', '100000')
    monkeypatch.setenv('CONTROL_ADMISSION_CPU_MILLIS', '100000')
    sub = create_sub(client, headers['root'], hostname='main.example.test', plan='small')
    settle(client, headers['root'])

    def limits(**values):
        with connect(dsn) as db:
            for key, value in values.items():
                db.execute('UPDATE subscriptions SET limits=jsonb_set(limits,%s,%s::text::jsonb) WHERE id=%s',
                           ([key], str(value), sub['id']))

    def staging():
        return wordpress_api.Repository(lambda: connect(dsn)).create_staging(
            site_id=str(uuid4()), hostname='staging.main.example.test', subscription_id=sub['id'],
            parent_domain_id=sub['primary_domain_id'], owner_id='u-c1', profile='micro')

    def sites():
        with connect(dsn) as db:
            return db.execute("SELECT count(*) AS n FROM sites WHERE owner_id='u-c1'").fetchone()['n']
    return SimpleNamespace(sub=sub, dsn=dsn, limits=limits, staging=staging, sites=sites)


@pytest.mark.parametrize('limit', ['max_sites', 'max_domains', 'max_subdomains', 'max_databases'])
def test_staging_is_refused_over_every_plan_limit(ready, limit):
    ready.limits(**{limit: 0})
    before = ready.sites()
    with pytest.raises(HTTPException) as caught:
        ready.staging()
    assert caught.value.status_code in (409, 422) and ready.sites() == before


def test_reseller_quota_covers_staging(ready):
    before = ready.sites()
    with connect(ready.dsn) as db:
        db.execute("UPDATE reseller_quotas SET max_sites=%s WHERE reseller_id='u-r1'", (before,))
    with pytest.raises(HTTPException) as refused:
        ready.staging()
    assert refused.value.detail == 'Reseller quota exceeded' and ready.sites() == before
    with connect(ready.dsn) as db:
        db.execute("UPDATE reseller_quotas SET max_sites=%s WHERE reseller_id='u-r1'", (before + 1,))
    assert ready.staging() and ready.sites() == before + 1
