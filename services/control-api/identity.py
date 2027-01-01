"""Password verification and non-recoverable, revocable bearer sessions."""
import hashlib
import secrets
import threading
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

class BoundedPasswords:
    def __init__(self):
        self.hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1)
        self.slots = threading.BoundedSemaphore(2)

    def hash(self, password):
        with self.slots:
            return self.hasher.hash(password)

    def verify(self, encoded, password):
        with self.slots:
            return self.hasher.verify(encoded, password)

    def check_needs_rehash(self, encoded):
        return self.hasher.check_needs_rehash(encoded)

PASSWORDS = BoundedPasswords()
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(32))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def verify(encoded, password):
    try:
        return PASSWORDS.verify(encoded or DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False


def public_user(row):
    return {k: row[k] for k in ('id', 'username', 'role', 'reseller_id', 'enabled')}
