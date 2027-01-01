import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1] / 'services' / 'control-api'


class ResellersPageStaticTest(unittest.TestCase):
    def test_page_uses_central_menu_and_no_inline_style(self):
        js = (ROOT / 'static/views/resellers.js').read_text()
        for needle in ('KatmanMenu.trigger', 'KatmanMenu.bind', "register('resellers'",
                       "'/resellers'", '/quota', "'PUT'", 'Bayi Ekle', 'Kotayı düzenle',
                       'data-modal-form', 'window.KatmanImpersonate'):
            self.assertIn(needle, js)
        for banned in ('style="', 'window.prompt', 'innerHTML +='):
            self.assertNotIn(banned, js)

    def test_api_routes_and_wiring(self):
        py = (ROOT / 'reseller_api.py').read_text()
        for needle in ("@app.get('/resellers')", "@app.get('/resellers/{reseller_id}')",
                       'superadmin(user)', 'disk_totals', '= ANY(%s)'):
            self.assertIn(needle, py)
        self.assertIn('install_resellers(app, connect, authenticate, superadmin)',
                      (ROOT / 'app.py').read_text())


if __name__ == '__main__':
    unittest.main()
