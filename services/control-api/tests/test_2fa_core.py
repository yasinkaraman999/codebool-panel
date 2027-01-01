"""Unit tests for the stdlib TOTP, sealing, recovery and QR implementation."""
import base64
import hashlib
import os
import secrets
import stat
import time

import pytest

from auth_2fa import (
    MAX_FAILURES, hotp, match_totp, new_recovery_codes, normalize_recovery,
    qr_matrix, qr_svg, random_secret, recovery_hash, seal, totp, unseal,
    _key_bytes, _qr_data_bits,
)

# RFC 6238 Appendix B: ASCII secret "12345678901234567890", SHA-1, 8 digits.
RFC_SECRET = base64.b32encode(b'12345678901234567890').decode().rstrip('=')


@pytest.mark.parametrize('moment,expected', [
    (59, '94287082'),
    (1111111109, '07081804'),
    (1111111111, '14050471'),
    (1234567890, '89005924'),
    (2000000000, '69279037'),
    (20000000000, '65353130'),
])
def test_rfc6238_vectors(moment, expected):
    assert totp(RFC_SECRET, at=moment, digits=8) == expected


def test_six_digit_default_and_base32_shape():
    secret = random_secret()
    assert len(secret) == 32 and secret == secret.upper()
    assert len(totp(secret)) == 6 and totp(secret).isdigit()


def test_window_is_exactly_one_step():
    secret = random_secret()
    now = 1_700_000_010  # step boundary aligned
    code_prev = totp(secret, at=now - 30)
    code_now = totp(secret, at=now)
    code_next = totp(secret, at=now + 30)
    assert match_totp(secret, code_prev, at=now) == int(now // 30) - 1
    assert match_totp(secret, code_now, at=now) == int(now // 30)
    assert match_totp(secret, code_next, at=now) == int(now // 30) + 1
    assert match_totp(secret, totp(secret, at=now + 60), at=now) is None
    assert match_totp(secret, totp(secret, at=now - 60), at=now) is None


def test_replay_rejected_for_same_or_older_step():
    secret = random_secret()
    now = 1_700_000_010
    step = int(now // 30)
    assert match_totp(secret, totp(secret, at=now), at=now, last_step=step - 1) == step
    assert match_totp(secret, totp(secret, at=now), at=now, last_step=step) is None
    assert match_totp(secret, totp(secret, at=now - 30), at=now, last_step=step) is None


def test_malformed_code_rejected():
    secret = random_secret()
    for value in ('', '12345', '1234567', 'abcdef', '12 34 5', None):
        assert match_totp(secret, value) is None


def make_key(tmp_path, mode=0o600):
    path = tmp_path / 'totp.key'
    path.write_bytes(secrets.token_bytes(32))
    os.chmod(path, mode)
    return path


def test_seal_roundtrip_and_tamper(tmp_path):
    key = _key_bytes(make_key(tmp_path))
    token = seal('JBSWY3DPEHPK3PXP', key)
    assert token.startswith('v1.') and 'JBSWY3DPEHPK3PXP' not in token
    assert unseal(token, key) == 'JBSWY3DPEHPK3PXP'
    parts = token.split('.')
    parts[2] = parts[2][:-2] + ('AA' if parts[2][-2:] != 'AA' else 'BB')
    with pytest.raises(ValueError):
        unseal('.'.join(parts), key)
    with pytest.raises(ValueError):
        unseal(token, secrets.token_bytes(32))


def test_key_file_permissions_enforced(tmp_path):
    assert len(_key_bytes(make_key(tmp_path, 0o640))) == 32
    with pytest.raises(RuntimeError):
        _key_bytes(make_key(tmp_path, 0o644))
    with pytest.raises(RuntimeError):
        _key_bytes(make_key(tmp_path, 0o660))
    short = tmp_path / 'short.key'
    short.write_bytes(b'x' * 16)
    os.chmod(short, 0o600)
    with pytest.raises(RuntimeError):
        _key_bytes(short)


def test_recovery_codes_shape_and_single_use_hash():
    codes = new_recovery_codes()
    assert len(codes) == 10 and len(set(codes)) == 10
    assert all(len(c) == 11 and c[5] == '-' for c in codes)
    normalized = normalize_recovery(codes[0].lower().replace('-', ' '))
    assert len(normalized) == 10
    assert recovery_hash('user-a', codes[0]) == recovery_hash('user-a', normalized)
    assert recovery_hash('user-a', codes[0]) != recovery_hash('user-b', codes[0])
    assert len(recovery_hash('user-a', codes[0])) == 64


URI = ('otpauth://totp/CloudPanel:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
       '&issuer=CloudPanel&algorithm=SHA1&digits=6&period=30')


def test_qr_matrix_golden():
    # The encoder was cross-checked byte-for-byte against a reference QR
    # implementation for versions 1-10 and all eight masks; this hash locks the
    # provisioned matrix so a refactor cannot silently corrupt scannability.
    matrix = qr_matrix(URI)
    assert len(matrix) == 49
    digest = hashlib.sha256('\n'.join(''.join(map(str, row)) for row in matrix).encode()).hexdigest()
    assert digest == 'cdc442d2602870c0f62d28fabc044b2da8ff7fed9d53d7d923083d2d68e1a270'


def test_qr_svg_is_self_contained():
    svg = qr_svg(URI)
    assert svg.startswith('<svg') and svg.endswith('</svg>')
    assert 'script' not in svg.lower() and '<image' not in svg.lower() and 'href' not in svg.lower()
    assert svg.count('http') == 1 and 'xmlns="http://www.w3.org/2000/svg"' in svg
    assert '<rect' in svg


def test_qr_capacity_growth():
    short = qr_matrix('x')
    long = qr_matrix('x' * 200)
    assert len(short) == 21
    assert len(long) > len(short)
    bits, sizes, ec = _qr_data_bits(b'x', 1)
    assert len(bits) == sum(sizes) * 8 and ec == 10
