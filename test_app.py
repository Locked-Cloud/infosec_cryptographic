"""Simple pytest suite covering all algorithms and required failure cases."""

import datetime as dt
import os

import pytest

from classical_ciphers import (
    caesar_decrypt,
    caesar_encrypt,
    mono_decrypt,
    mono_encrypt,
    playfair_decrypt,
    playfair_encrypt,
    transposition_decrypt,
    transposition_encrypt,
)
from modern_crypto import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    aes_generate_key,
    des_decrypt,
    des_encrypt,
    hmac_sign,
    hmac_verify,
    hotp_code,
    hotp_verify,
    hybrid_decrypt,
    hybrid_encrypt,
    otp_new_secret,
    rsa_decrypt,
    rsa_encrypt,
    rsa_generate_keys,
    sha256_hex,
    totp_code,
    totp_verify,
)


def test_classical_ciphers():
    # Caesar (2 examples)
    assert caesar_decrypt(caesar_encrypt("Hello!", 3), 3) == "Hello!"
    assert caesar_decrypt(caesar_encrypt("Security", 10), 10) == "Security"

    # Monoalphabetic (2 examples)
    key = "QWERTYUIOPASDFGHJKLZXCVBNM"
    assert mono_decrypt(mono_encrypt("Attack!", key), key) == "Attack!"
    assert mono_decrypt(mono_encrypt("Crypto 101", key), key) == "Crypto 101"

    # Playfair (2 examples)
    ct1, _, _ = playfair_encrypt("BALLOON", "MONARCHY")
    assert playfair_decrypt(ct1, "MONARCHY") == "BALXLOON"
    ct2, _, _ = playfair_encrypt("JAZZ", "KEYWORD")
    assert playfair_decrypt(ct2, "KEYWORD") == "IAZXZX"

    # Transposition (2 examples)
    ct3 = transposition_encrypt("WE ARE DISCOVERED", "ZEBRAS")
    assert transposition_decrypt(ct3, "ZEBRAS", strip_padding=True) == "WE ARE DISCOVERED"
    ct4 = transposition_encrypt("CRYPTOGRAPHY", "KEY1")
    assert transposition_decrypt(ct4, "KEY1") == "CRYPTOGRAPHY"


def test_des_and_aes_gcm():
    des_key = os.urandom(8)
    iv, ct = des_encrypt("DES Test", des_key)
    assert des_decrypt(ct, des_key, iv) == "DES Test"

    aes_key = aes_generate_key(256)
    nonce, aes_ct = aes_gcm_encrypt("AES Test", aes_key)
    assert aes_gcm_decrypt(aes_ct, aes_key, nonce) == "AES Test"

    with pytest.raises(ValueError):
        aes_gcm_decrypt(aes_ct, aes_generate_key(256), nonce)  # wrong key
    with pytest.raises(ValueError):
        aes_gcm_decrypt(bytes([aes_ct[0] ^ 1]) + aes_ct[1:], aes_key, nonce)  # tampered


def test_rsa_and_hybrid():
    priv, pub = rsa_generate_keys()
    wrong_priv, _ = rsa_generate_keys()

    ct = rsa_encrypt(b"Short", pub)
    assert rsa_decrypt(ct, priv) == b"Short"
    with pytest.raises(ValueError):
        rsa_encrypt(b"A" * 300, pub)  # too large

    wrapped, nonce, hyb_ct = hybrid_encrypt("Long hybrid payload " * 10, pub)
    assert hybrid_decrypt(wrapped, nonce, hyb_ct, priv) == "Long hybrid payload " * 10
    with pytest.raises(ValueError):
        hybrid_decrypt(wrapped, nonce, hyb_ct, wrong_priv)  # wrong private key


def test_sha256_hmac_and_otp():
    assert sha256_hex("Security") != sha256_hex("security")

    key = os.urandom(32)
    tag = hmac_sign("hello", key)
    assert hmac_verify("hello", key, tag) is True
    assert hmac_verify("hello!", key, tag) is False
    assert hmac_verify("hello", os.urandom(32), tag) is False

    secret = otp_new_secret()
    hcode = hotp_code(secret, 1)
    assert hotp_verify(secret, hcode, 1) is True
    assert hotp_verify(secret, hcode, 2) is False

    now = dt.datetime(2026, 12, 11, 17, 0, 0, tzinfo=dt.timezone.utc)
    tcode = totp_code(secret, for_time=now)
    assert totp_verify(secret, tcode, for_time=now) is True
    old_code = totp_code(secret, for_time=now - dt.timedelta(seconds=120))
    assert totp_verify(secret, old_code, for_time=now) is False
