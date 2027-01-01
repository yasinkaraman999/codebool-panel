"""Static check: the deploy manifest installs every module app.py imports.

`ops/deploy-control-api.sh` installs an explicit file list into
/opt/cloudpanel-control/api. That list silently fell behind app.py once
(db_api.py was imported but never copied), which crash-looped the unit with
ModuleNotFoundError only on the target host. These tests read the manifest as
text - no VM, no shell execution - and compare it with app.py's direct
imports of modules that live in services/control-api/.
"""
import ast
import shlex
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
MANIFEST = SERVICE_DIR.parents[1] / 'ops' / 'deploy-control-api.sh'
API_DEST = '/opt/cloudpanel-control/api'


def install_targets(line):
    tokens = shlex.split(line, comments=True)
    if not tokens or tokens[0] != 'install':
        return None
    args = [token for token in tokens[1:] if not token.startswith('-')]
    if len(args) < 2:
        return None
    destination, sources = args[-1], args[:-1]
    return [source for source in sources if '/' in source], destination.rstrip('/')


def api_installs():
    """Source paths installed into the API directory, exactly as listed."""
    installed = []
    for line in MANIFEST.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        parsed = install_targets(stripped)
        if parsed is None:
            continue
        sources, destination = parsed
        if destination != API_DEST:
            continue
        installed.extend(sources)
    return installed


def installed_api_modules():
    return {Path(source).name for source in api_installs()}


def local_app_imports():
    """Direct imports in app.py that resolve to a sibling *.py module."""
    tree = ast.parse((SERVICE_DIR / 'app.py').read_text())
    imported = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split('.')[0])
    return {name for name in imported if (SERVICE_DIR / (name + '.py')).is_file()}


def test_manifest_parser_finds_the_api_install_line():
    modules = installed_api_modules()
    assert 'app.py' in modules, 'parser did not locate the API install line'
    assert 'requirements.txt' in modules
    assert 'static' not in modules and len(modules) > 5


def test_every_module_imported_by_app_is_installed():
    expected = {name + '.py' for name in local_app_imports()}
    missing = sorted(expected - installed_api_modules())
    assert not missing, 'deploy manifest omits modules imported by app.py: ' + ', '.join(missing)


def test_db_api_is_imported_so_the_manifest_must_ship_it():
    # Regression pin for the reported defect: if app.py stops importing db_api,
    # this test fails loudly instead of letting the coverage check go stale.
    assert 'db_api' in local_app_imports()
    assert 'db_api.py' in installed_api_modules()


def installed_file_pairs():
    """(source, destination) for every single-file install of code.

    Covers the API directory and /usr/local/sbin; glob installs (static assets,
    migrations) are excluded because they are not modules.
    """
    pairs = set()
    for line in MANIFEST.read_text().splitlines():
        parsed = install_targets(line.strip())
        if parsed is None:
            continue
        sources, destination = parsed
        if destination not in (API_DEST, '/usr/local/sbin', '/usr/local/lib/cloudpanel'):
            continue
        for source in sources:
            if '*' in source:
                continue
            pairs.add((source, destination + '/' + Path(source).name))
    return pairs


def hash_table():
    """The `installed_files=( ... )` entries the deploy script verifies."""
    text = MANIFEST.read_text()
    start = text.index('installed_files=(')
    end = text.index('\n)', start)
    entries = set()
    for raw in text[start:end].splitlines():
        stripped = raw.strip()
        if not stripped.startswith("'"):
            continue
        source, _, destination = stripped.strip("'").partition('|')
        entries.add((source, destination))
    return entries


def test_deploy_verifies_installed_hashes():
    text = MANIFEST.read_text()
    assert 'sha256sum' in text, 'deploy script no longer hashes installed files'
    assert 'verify_installed_files' in text, 'deploy script lost its post-install check'
    assert text.count('verify_installed_files') >= 2, 'verify_installed_files is defined but never called'
    assert 'installed sha256' in text and 'source sha256' in text, 'mismatch must name both hashes'


def test_deploy_checks_staging_freshness():
    text = MANIFEST.read_text()
    assert 'STAGING_ROOT' in text, 'deploy script no longer guards a staged source tree'
    assert 'staging_freshness_check "$tree"' in text, 'staging guard is not wired to the installed files'
    assert 'rsync -a --delete' in text, 'stale staging must fail with a re-sync instruction'


def test_hash_check_covers_every_installed_module():
    missing = sorted(installed_file_pairs() - hash_table())
    assert not missing, 'deploy hash check omits installed files: ' + ', '.join(
        '%s -> %s' % pair for pair in missing)


def test_controlapi_is_not_in_www_data():
    """That group opens the WAF audit log and the webmail data; the API needs neither."""
    text = MANIFEST.read_text()
    assert 'usermod -aG www-data controlapi' not in text
    assert text.index('gpasswd -d controlapi www-data') < text.index('systemctl restart cloudpanel-control.service')


def test_subscription_api_and_domain_alias_are_installed():
    """Subscription/domain M1: the router module and the root alias helper.

    The alias helper wrapper is a no-argument exec whose actions arrive as
    stdin JSON, so its sudoers line must be exact and the helper module must be
    readable from the library directory the wrapper imports from.
    """
    assert 'subscription_api.py' in installed_api_modules()
    pairs = installed_file_pairs()
    assert ('ops/cloudpanel-domain-alias', '/usr/local/sbin/cloudpanel-domain-alias') in pairs
    assert ('ops/alias_helper.py', '/usr/local/lib/cloudpanel/alias_helper.py') in pairs
    sudoers = (SERVICE_DIR / 'sudoers').read_text()
    assert ('/usr/local/sbin/cloudpanel-domain-alias' in sudoers), (
        'sudoers does not grant the domain alias helper')
    for line in sudoers.splitlines():
        if 'cloudpanel-domain-alias' in line:
            assert line.rstrip().endswith('/usr/local/sbin/cloudpanel-domain-alias'), (
                'alias helper line must not take arguments on argv: ' + line)
