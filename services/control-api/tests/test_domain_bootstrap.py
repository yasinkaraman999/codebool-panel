"""Post-create hook: builtin DNS from the template, then mail (Plesk default)."""
from types import SimpleNamespace

import subscription_api


def fake_app(calls, mail_result=None):
    state = SimpleNamespace(
        dns_bootstrap=lambda domain_id: calls.append(('dns', domain_id)) or {'status': 'ok'},
        mail_enable_system=lambda domain_id: calls.append(('mail', domain_id))
        or (mail_result or {'status': 'ok'}))
    return SimpleNamespace(state=state)


def test_sync_runs_dns_then_mail():
    calls = []
    result = subscription_api.bootstrap_domain_services(fake_app(calls), 'd1', True,
                                                        mode='sync')
    assert calls == [('dns', 'd1'), ('mail', 'd1')]
    assert result['dns']['status'] == 'ok' and result['mail']['status'] == 'ok'


def test_mail_off_only_builds_dns():
    calls = []
    subscription_api.bootstrap_domain_services(fake_app(calls), 'd1', False, mode='sync')
    assert calls == [('dns', 'd1')]


def test_off_mode_does_nothing():
    calls = []
    assert subscription_api.bootstrap_domain_services(fake_app(calls), 'd1', True,
                                                      mode='off') is None
    assert calls == []


def test_missing_hooks_are_tolerated():
    app = SimpleNamespace(state=SimpleNamespace())
    assert subscription_api.bootstrap_domain_services(app, 'd1', True, mode='sync') == {}


def test_thread_mode_returns_immediately():
    calls = []
    result = subscription_api.bootstrap_domain_services(fake_app(calls), 'd1', True,
                                                        mode='thread')
    assert result == {'status': 'started'}


def test_new_domains_default_to_mail_on():
    assert subscription_api.SubscriptionIn.model_fields['mail_enabled'].default is True
    assert subscription_api.DomainIn.model_fields['mail_enabled'].default is True
