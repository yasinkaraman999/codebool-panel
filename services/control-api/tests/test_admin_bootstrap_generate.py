"""Non-interactive superadmin bootstrap for the one-shot installer."""
import string

import admin


def test_generated_password_has_every_class_and_length():
    for _ in range(50):
        value = admin.generated_password()
        assert len(value) == 24
        assert any(c in string.ascii_uppercase for c in value)
        assert any(c in string.ascii_lowercase for c in value)
        assert any(c in string.digits for c in value)
        assert all(c.isalnum() for c in value)
    assert len({admin.generated_password() for _ in range(20)}) == 20
