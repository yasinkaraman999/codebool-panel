"""Fixtures for the local mail-stack static and render tests."""
from __future__ import annotations

import importlib.util
import tempfile
from importlib.machinery import SourceFileLoader
from pathlib import Path

import shutil

import pytest

from mail_fixtures import FakeDB, TEMPLATES  # noqa: F401 - re-exported

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'ops' / 'mail-server' / 'cloudpanel-mail-helper'


def load_helper():
    loader = SourceFileLoader('cloudpanel_mail_helper', str(HELPER))
    spec = importlib.util.spec_from_loader('cloudpanel_mail_helper', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope='session')
def helper():
    return load_helper()


@pytest.fixture(autouse=True)
def _no_real_rspamd(monkeypatch):
    # On a panel host rspamd is installed and its /etc files are root-only:
    # a test must never try to rewrite the real configuration.
    real_which = shutil.which
    monkeypatch.setattr(shutil, 'which',
                        lambda name, *a, **k: None if name in ('rspamd', 'rspamadm')
                        else real_which(name, *a, **k))


@pytest.fixture
def fake_db():
    return FakeDB()


@pytest.fixture
def conf(helper):
    values = dict(helper.DEFAULTS)
    values['template_dir'] = str(TEMPLATES)
    values['state_dir'] = tempfile.mkdtemp(prefix='mail-state-')
    values['backup_dir'] = tempfile.mkdtemp(prefix='mail-backup-')
    values['dkim_dir'] = tempfile.mkdtemp(prefix='mail-dkim-')
    values['vmail_home'] = tempfile.mkdtemp(prefix='mail-vmail-')
    return values
