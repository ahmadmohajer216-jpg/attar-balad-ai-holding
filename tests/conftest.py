import os
import tempfile
from pathlib import Path


_test_db = Path(tempfile.gettempdir()) / f"ai-holding-tests-{os.getpid()}.sqlite3"
os.environ["DATABASE_URL"] = f"sqlite:///{_test_db.as_posix()}"
os.environ["AUTH_SECRET_KEY"] = "test-only-auth-secret-value-32-characters-minimum"
os.environ["TOTP_ENCRYPTION_KEY"] = "test-only-encryption-secret-value-32-characters"
os.environ["COOKIE_SECURE"] = "true"


import pytest
from app import auth


@pytest.fixture(autouse=True)
def test_crypto_backends(monkeypatch):
    # Keep route tests offline when optional native crypto wheels are not installed.
    # Production functions remain Argon2id and AES-GCM; these fakes are test scoped.
    monkeypatch.setattr(auth, "hash_password", lambda value: "test-hash:" + value)
    monkeypatch.setattr(auth, "verify_password", lambda stored, value: stored == "test-hash:" + value)
    monkeypatch.setattr(auth, "encrypt_totp_secret", lambda value: "test-encrypted:" + value)
    monkeypatch.setattr(auth, "decrypt_totp_secret", lambda value: value.removeprefix("test-encrypted:"))
