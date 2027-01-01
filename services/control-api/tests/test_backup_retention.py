"""GFS retention math over synthetic days, boundaries and safety floors."""
import datetime

import backup_helper as bh

UTC = datetime.timezone.utc


def run_at(moment, pinned=False, manual=False, size=100):
    return bh.RunInfo(bh.stamp(moment), moment, bytes=size, pinned=pinned, manual=manual)


def test_daily_keeps_newest_per_day_and_prunes_the_rest():
    start = datetime.datetime(2026, 1, 1, tzinfo=UTC)
    runs = [run_at(start + datetime.timedelta(days=day)) for day in range(10)]
    pruned, classes = bh.select_prune(runs, {'daily': 3, 'weekly': 0, 'monthly': 0,
                                             'keep_last': 1, 'min_runs': 1},
                                      now=start + datetime.timedelta(days=10))
    assert len(pruned) == 7
    assert classes[runs[-1].snapshot] == 'daily'
    assert runs[0].snapshot in pruned


def test_weekly_and_monthly_windows_are_ordered():
    start = datetime.datetime(2025, 1, 1, tzinfo=UTC)
    runs = [run_at(start + datetime.timedelta(days=7 * week)) for week in range(30)]
    pruned, classes = bh.select_prune(runs, {'daily': 1, 'weekly': 4, 'monthly': 3,
                                             'keep_last': 1, 'min_runs': 1},
                                      now=start + datetime.timedelta(days=7 * 31))
    survivors = [item for item in runs if item.snapshot not in pruned]
    assert len(survivors) == 8
    assert 'weekly' in classes.values()
    assert 'monthly' in classes.values()


def test_pinned_and_min_runs_are_never_pruned():
    start = datetime.datetime(2026, 1, 1, tzinfo=UTC)
    runs = [run_at(start + datetime.timedelta(days=day), pinned=(day == 0)) for day in range(5)]
    pruned, _ = bh.select_prune(runs, {'daily': 0, 'weekly': 0, 'monthly': 0,
                                       'keep_last': 1, 'min_runs': 3},
                                now=start + datetime.timedelta(days=10))
    assert runs[0].snapshot not in pruned
    # newest keep_last + min_runs newest plus the pinned oldest
    assert len([item for item in runs if item.snapshot not in pruned]) == 4


def test_newest_run_younger_than_26_hours_is_kept():
    now = datetime.datetime(2026, 1, 10, 12, tzinfo=UTC)
    young = run_at(now - datetime.timedelta(hours=1))
    old = run_at(now - datetime.timedelta(days=5))
    pruned, _ = bh.select_prune([young, old], {'daily': 0, 'weekly': 0, 'monthly': 0,
                                               'keep_last': 1, 'min_runs': 1}, now=now)
    assert young.snapshot not in pruned
    assert old.snapshot in pruned


def test_empty_retention_prunes_nothing_when_min_runs_covers_all():
    start = datetime.datetime(2026, 2, 1, tzinfo=UTC)
    runs = [run_at(start + datetime.timedelta(days=day)) for day in range(4)]
    pruned, _ = bh.select_prune(runs, {'daily': 6, 'weekly': 4, 'monthly': 3,
                                       'keep_last': 2, 'min_runs': 4},
                                now=start + datetime.timedelta(days=20))
    assert pruned == []
