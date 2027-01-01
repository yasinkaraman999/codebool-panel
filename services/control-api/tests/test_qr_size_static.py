"""The 2FA QR code must stay large enough for a phone camera."""
import re
from pathlib import Path

CSS = (Path(__file__).resolve().parents[1] / 'static/views.css').read_text()


def test_qr_code_overrides_the_global_icon_size():
    rule = re.search(r'\.qr-box svg\{([^}]*)\}', CSS)
    assert rule
    width = re.search(r'(?<![-\w])width:(\d+)px', rule.group(1))
    assert width and int(width.group(1)) >= 232
