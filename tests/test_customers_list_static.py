import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1] / 'services' / 'control-api'


class CustomersListStaticTest(unittest.TestCase):
    def test_row_menu_and_quota(self):
        js = (ROOT / 'static/views/customers.js').read_text()
        for needle in ('data-cu-more', 'KatmanMenu.trigger', 'KatmanMenu.bind',
                       'quotaHtml', 'disk_used_bytes', 'Sınırsız'):
            self.assertIn(needle, js)
        self.assertNotIn('cu-menu', js)
        self.assertNotIn('style="', js)

    def test_api_fields(self):
        py = (ROOT / 'customer_api.py').read_text()
        for needle in ("'disk_used_bytes'", "'disk_limit_mb'", 'def disk_totals', '= ANY(%s)'):
            self.assertIn(needle, py)


if __name__ == '__main__':
    unittest.main()
