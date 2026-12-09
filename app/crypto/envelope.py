"""AES-256-GCM envelope encryption (D1).

Each document has its own data key. The associated data binds a ciphertext to its
row, so a ciphertext copied into another document or chunk fails authentication
instead of decrypting as someone else's record.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12


class DecryptionError(Exception):
    pass


def new_data_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, blob: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError from exc


def document_aad(tenant: str, document_id: str, field: str) -> bytes:
    return f"doc|{tenant}|{document_id}|{field}".encode()


def chunk_aad(tenant: str, document_id: str, revision: int, chunk_id: str) -> bytes:
    return f"chunk|{tenant}|{document_id}|{revision}|{chunk_id}".encode()
