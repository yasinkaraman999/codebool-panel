import threading
import time

import pytest

from mail_domain_api import cached_status_helper


def build(ttl=15.0, delay=0):
    calls, now = [], [100.0]

    def helper(action, payload):
        calls.append(action)
        if delay:
            time.sleep(delay)
        if action == 'boom':
            raise RuntimeError('x')
        return {'status': 'ok', 'n': len(calls)}
    return cached_status_helper(helper, ttl=ttl, clock=lambda: now[0]), calls, now


def test_status_is_shared_until_ttl():
    call, calls, now = build()
    assert call('status', {}) is call('status', {})
    now[0] += 16
    call('status', {})
    assert calls == ['status', 'status']


def test_changes_drop_the_snapshot_but_quota_report_does_not():
    call, calls, _ = build()
    call('status', {})
    call('quota-report', {})
    call('status', {})
    assert calls.count('status') == 1
    call('sync', {})
    call('status', {})
    assert calls.count('status') == 2
    with pytest.raises(RuntimeError):
        call('boom', {})
    call('status', {})
    assert calls.count('status') == 3


def test_parallel_callers_share_one_run():
    call, calls, _ = build(delay=0.1)
    threads = [threading.Thread(target=call, args=('status', {})) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert calls == ['status']
