"""Service actions (ops/cloudpanel-hostctl)."""
import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader('hostctl_test', str(ROOT / 'ops' / 'cloudpanel-hostctl'))
h = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
sys.dont_write_bytecode = True
loader.exec_module(h)


def test_only_listed_actions():
    for payload in ({'service': 'x', 'action': 'restart'}, {'service': 'ssh', 'action': 'restart'},
                    {'service': 'nginx', 'action': 'stop'}, {}):
        with pytest.raises(h.HostError):
            h.act(payload)
