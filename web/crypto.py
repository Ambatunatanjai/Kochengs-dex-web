"""Enkripsi kredensial dan pembuatan rahasia."""

from __future__ import annotations

import secrets
import string

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


class EncryptionError(RuntimeError):
    """Kegagalan enkripsi/dekripsi yang tidak boleh membocorkan nilai asli."""


def _cipher() -> Fernet:
    key = current_app.config.get("ENCRYPTION_KEY", "")
    if not key:
        raise EncryptionError("ENCRYPTION_KEY belum dikonfigurasi.")
    cipher = current_app.extensions.get("kochengsdex_cipher")
    if cipher is None:
        try:
            cipher = Fernet(key.encode("utf-8") if isinstance(key, str) else key)
        except (ValueError, TypeError) as exc:
            raise EncryptionError("ENCRYPTION_KEY tidak valid.") from exc
        current_app.extensions["kochengsdex_cipher"] = cipher
    return cipher


def encrypt_text(value: str) -> str:
    if not isinstance(value, str):
        raise EncryptionError("Nilai yang dienkripsi harus berupa string.")
    return _cipher().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_text(token: str) -> str:
    if not token:
        raise EncryptionError("Ciphertext kosong.")
    try:
        return _cipher().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError) as exc:
        raise EncryptionError("Kredensial tidak dapat didekripsi. Periksa kembali ENCRYPTION_KEY.") from exc


def generate_password(length: int = 20) -> str:
    """Membuat password acak yang aman untuk akun Windows lokal."""

    length = max(12, min(int(length), 64))
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#$%^&*"
    alphabet = upper + lower + digits + symbols
    required = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
    characters = required + remaining
    # Fisher-Yates dengan secrets agar posisi karakter wajib tidak dapat ditebak.
    for index in range(len(characters) - 1, 0, -1):
        swap = secrets.randbelow(index + 1)
        characters[index], characters[swap] = characters[swap], characters[index]
    return "".join(characters)


def secret_hint(value: str, keep: int = 4) -> str:
    """Menampilkan petunjuk singkat tanpa membocorkan nilai penuh."""

    if not value:
        return "belum diatur"
    cleaned = value.strip()
    if len(cleaned) <= keep:
        return "•" * len(cleaned)
    return ("•" * 8) + cleaned[-keep:]


def constant_time_compare(left: str, right: str) -> bool:
    return secrets.compare_digest(left or "", right or "")


# Ekspor kecil agar mudah dipakai di template/CLI.
PASSWORD_ALPHABET = string.ascii_letters + string.digits
