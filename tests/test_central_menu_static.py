import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'


class CentralMenuStaticTest(unittest.TestCase):
    def test_menu_component_wired(self):
        self.assertTrue((STATIC / 'views' / 'menu.js').is_file())
        menu = (STATIC / 'views' / 'menu.js').read_text(encoding='utf-8')
        self.assertIn('window.KatmanMenu', menu)
        self.assertNotIn('innerHTML', menu.replace('(innerHTML yok)', ''))
        index = (STATIC / 'index.html').read_text(encoding='utf-8')
        self.assertIn('/ui/views/menu.js', index)
        self.assertLess(index.index('/ui/views/menu.js'), index.index('/ui/app.js'))
        self.assertIn('menu.js', (API / 'browser.py').read_text(encoding='utf-8'))
        self.assertIn('static/views/menu.js',
                      (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8'))

    def test_no_page_specific_row_menu_css(self):
        for css in STATIC.glob('*.css'):
            text = css.read_text(encoding='utf-8')
            for needle in ('.cu-menu{', '.dom-menu{', '.cu-rowmenu{', '.dom-menu-btn{'):
                self.assertNotIn(needle, text, '%s defines %s' % (css.name, needle))

    def test_pages_use_central_menu(self):
        app = (STATIC / 'app.js').read_text(encoding='utf-8')
        cust = (STATIC / 'views' / 'customers.js').read_text(encoding='utf-8')
        self.assertIn("KatmanMenu.bind(document,'[data-dom-menu]'", app)
        self.assertNotIn('uiDomMenuToggle', app)
        self.assertIn('KatmanMenu.bind(root', cust)


if __name__ == '__main__':
    unittest.main()
