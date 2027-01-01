import importlib.util
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('helper', Path(__file__).parents[1] / 'helper.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


@pytest.mark.parametrize('args', [[], ['status', 'extra'], ['restart-node;id'], ['deploy', '/tmp/evil'], ['set-node-quota', '512m'], ['set-node-quota', 'micro', 'extra'], ['../deploy']])
def test_exact_helper_allowlist(args):
    with pytest.raises(ValueError):
        helper.validate_args(args)


def test_allowlisted_actions():
    for args in helper.ALLOWED:
        assert helper.validate_args(args) == args[0]


def test_untrusted_source_rejected(tmp_path):
    path = tmp_path / 'source'
    path.write_text('data')
    with pytest.raises(RuntimeError):
        helper.trusted(path)
    link = tmp_path / 'link'
    link.symlink_to(path)
    with pytest.raises(RuntimeError):
        helper.trusted(link)


def test_timeout_kills_child_process_group():
    import subprocess
    with pytest.raises(subprocess.TimeoutExpired):
        helper.command(['/bin/sleep', '2'], timeout=.05)
