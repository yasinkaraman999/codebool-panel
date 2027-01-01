"""Help topics: every topic a screen names exists, and every page has one."""
import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / 'services/control-api/static'
HELP = (STATIC / 'views/help.js').read_text().split('*/', 1)[1]
TOPICS = set(re.findall(r"^    '([a-z]+\.[a-z-]+)': \{ title:", HELP, re.M))


def test_named_topics_exist():
    used = set(re.findall(r"'((?:docker|page|sub|dom|field)\.[a-z-]+)'", HELP))
    for path in STATIC.glob('views/docker*.js'):
        text = path.read_text()
        used |= set(re.findall(r"KatmanHelp\.button\('([^'@]+)'\)", text)) - {'docker.'}
        tabs = re.search(r'TABS = \[(.*?)\];', text, re.S)
        if tabs:
            used |= {'docker.' + re.sub('^networks$', 'network', key)
                     for key in re.findall(r"\['([a-z]+)'", tabs.group(1))}
    assert used and not used - TOPICS, used - TOPICS


def test_pages_and_tabs_have_a_topic():
    app = (STATIC / 'app.js').read_text()
    for name, prefix in (('SUB', 'sub'), ('DOM', 'dom')):
        mapped = set(re.findall(r'(\w+):', re.search(r'var %s = \{(.*?)\};' % name, HELP).group(1)))
        source = re.search(r'const UI_TABS_SUB=\[(.*?)\];', app).group(1) if name == 'SUB' else ''
        for key in re.findall(r"\['([a-z]+)'", source):
            assert key in mapped or prefix + '.' + key in TOPICS, key


def test_labels_inside_a_label_are_not_buttons():
    # A <button> inside <label> would become the label's target instead of the input.
    assert '<span class="hp-btn" role="button"' in HELP and "'<button" not in HELP


def test_help_loads_before_the_shell_is_drawn():
    html = (STATIC / 'index.html').read_text()
    assert html.index('/ui/i18n.js') < html.index('/ui/views/help.js') < html.index('/ui/app.js')
