"""Automated tests covering all PDF requirements and failure cases."""

import time

import pytest

from data import aes, classical, des, hashing, otp, rsa


def test_classical_ciphers():
    # Caesar (2 examples)
    assert classical.caesar_decrypt(classical.caesar_encrypt("Hello!", 3), 3) == "Hello!"
    assert classical.caesar_decrypt(classical.caesar_encrypt("Security 101", 10), 10) == "Security 101"

    # Monoalphabetic (2 examples)
    k1 = classical.generate_mono_key()
    assert classical.mono_decrypt(classical.mono_encrypt("Attack!", k1), k1) == "Attack!"
    k2 = classical.generate_mono_key()
    assert classical.mono_decrypt(classical.mono_encrypt("Crypto Demo", k2), k2) == "Crypto Demo"

    # Playfair (2 examples)
    assert classical.playfair_decrypt(classical.playfair_encrypt("BALLOON", "MONARCHY"), "MONARCHY") == "BALXLOON"
    assert classical.playfair_decrypt(classical.playfair_encrypt("JAZZ", "KEYWORD"), "KEYWORD") == "IAZXZX"

    # Transposition (2 examples)
    tr1 = classical.transposition_encrypt("WE ARE DISCOVERED", "ZEBRAS")
    assert classical.transposition_decrypt(tr1["cipher"], "ZEBRAS") == "WEAREDISCOVERED"
    tr2 = classical.transposition_encrypt("CRYPTOGRAPHY", "KEY")
    assert classical.transposition_decrypt(tr2["cipher"], "KEY") == "CRYPTOGRAPHY"


def test_des():
    enc = des.des_encrypt_block_hex(des.DES_TEST["plaintext"], des.DES_TEST["key"])
    assert enc["ciphertext"] == des.DES_TEST["expected"]
    assert des.des_decrypt_block_hex(enc["ciphertext"], des.DES_TEST["key"])["plaintext"] == des.DES_TEST["plaintext"]

    ct_text = des.des_encrypt_text("Arbitrary length DES message!", des.DES_TEST["key"])
    assert des.des_decrypt_text(ct_text, des.DES_TEST["key"]) == "Arbitrary length DES message!"


def test_aes_gcm_all_key_sizes_and_failures():
    for bits in (128, 192, 256):
        key = aes.generate_key(bits)
        nonce = aes.random_bytes(12)
        ct = aes.gcm_encrypt(key, nonce, b"AES-GCM test")
        assert aes.gcm_decrypt(key, nonce, ct) == b"AES-GCM test"

        with pytest.raises(ValueError):
            aes.gcm_decrypt(aes.generate_key(bits), nonce, ct)
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        with pytest.raises(ValueError):
            aes.gcm_decrypt(key, nonce, tampered)


def test_rsa_and_hybrid():
    kp = rsa.generate_keypair()
    wrong_kp = rsa.generate_keypair()

    ct = rsa.oaep_encrypt(kp, b"Short RSA")
    assert rsa.oaep_decrypt(kp, ct) == b"Short RSA"
    with pytest.raises(rsa.RsaError):
        rsa.oaep_encrypt(kp, b"A" * 200)

    aes_key = aes.generate_key(256)
    nonce = aes.random_bytes(12)
    payload = b"Long hybrid payload " * 10
    ct_data = aes.gcm_encrypt(aes_key, nonce, payload)
    wrapped = rsa.oaep_encrypt(kp, aes_key)

    assert aes.gcm_decrypt(rsa.oaep_decrypt(kp, wrapped), nonce, ct_data) == payload
    with pytest.raises(rsa.RsaError):
        rsa.oaep_decrypt(wrong_kp, wrapped)


def test_hash_hmac_and_otp():
    d1 = hashing.sha256_hex("Security")
    d2 = hashing.sha256_hex("security")
    assert d1 != d2 and hashing.hex_bit_diff(d1, d2) > 80

    tag = hashing.hmac_sha256_hex("secret-key", "hello")
    assert hashing.hmac_verify_hex("secret-key", "hello", tag) is True
    assert hashing.hmac_verify_hex("secret-key", "hello!", tag) is False
    assert hashing.hmac_verify_hex("wrong-key", "hello", tag) is False

    secret = otp.generate_secret()
    hcode = otp.hotp(secret, 1)
    assert otp.verify_hotp(secret, hcode, 1)["valid"] is True
    assert otp.verify_hotp(secret, "000001" if hcode == "000000" else "000000", 1)["valid"] is False
    assert otp.verify_hotp(secret, hcode, 5)["valid"] is False

    now = int(time.time())
    tcode = otp.totp(secret, now)
    assert otp.verify_totp(secret, tcode, now)["valid"] is True
    assert otp.verify_totp(secret, "000001" if tcode == "000000" else "000000", now)["valid"] is False
    expired = otp.totp(secret, now - 5 * otp.TOTP_STEP)
    assert otp.verify_totp(secret, expired, now)["valid"] is False
