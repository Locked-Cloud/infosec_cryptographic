# AES-GCM using the established `cryptography` library (128 / 192 / 256-bit keys).

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VALID_KEY_BITS = (128, 192, 256)


def generate_key(bits=256):
    if bits not in VALID_KEY_BITS:
        raise ValueError("AES key size must be 128, 192, or 256 bits.")
    return AESGCM.generate_key(bit_length=bits)


def random_bytes(n):
    return os.urandom(n)


def gcm_encrypt(key, nonce, plaintext, aad=b""):
    if len(key) * 8 not in VALID_KEY_BITS:
        raise ValueError("AES key must be 16, 24, or 32 bytes (128, 192, or 256 bits).")
    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes (96 bits).")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def gcm_decrypt(key, nonce, data, aad=b""):
    if len(key) * 8 not in VALID_KEY_BITS:
        raise ValueError("AES key must be 16, 24, or 32 bytes (128, 192, or 256 bits).")
    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes (96 bits).")
    try:
        return AESGCM(key).decrypt(nonce, data, aad)
    except InvalidTag as exc:
        raise ValueError("GCM authentication failed (wrong key, nonce, or modified ciphertext).") from exc
