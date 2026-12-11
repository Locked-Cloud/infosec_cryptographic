"""Modern cryptography modules using established libraries (DES, AES-GCM, RSA-OAEP, Hybrid, SHA-256, HMAC, OTP)."""

import datetime as dt
import os

import pyotp
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --- 1. DES (Educational Only) ---

def des_encrypt(plaintext, key):
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    if len(key) != 8:
        raise ValueError("DES key must be 8 bytes (16 hex characters).")
    iv = os.urandom(8)
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), 8))
    return iv, ciphertext


def des_decrypt(ciphertext, key, iv):
    if len(key) != 8 or len(iv) != 8:
        raise ValueError("DES key and IV must be 8 bytes each.")
    try:
        cipher = DES.new(key, DES.MODE_CBC, iv=iv)
        return unpad(cipher.decrypt(ciphertext), 8).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("DES decryption failed.") from exc


# --- 2. AES-GCM ---

def aes_generate_key(bits=256):
    return AESGCM.generate_key(bit_length=bits)


def aes_gcm_encrypt(plaintext, key):
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes (128, 192, or 256 bits).")
    nonce = os.urandom(12)  # Always generate a fresh 96-bit nonce
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce, ciphertext


def aes_gcm_decrypt(ciphertext, key, nonce):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes.")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise ValueError("AES-GCM decryption failed: wrong key or modified ciphertext.") from exc


# --- 3. RSA-OAEP & Hybrid Encryption ---

def rsa_generate_keys(key_size=2048):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def rsa_max_bytes(public_key):
    return (public_key.key_size // 8) - 2 * 32 - 2


def rsa_encrypt(data_bytes, public_key):
    if not data_bytes:
        raise ValueError("Input cannot be empty.")
    limit = rsa_max_bytes(public_key)
    if len(data_bytes) > limit:
        raise ValueError(f"Message too large for RSA-OAEP ({len(data_bytes)} > {limit} bytes). Use Hybrid Encryption.")
    return public_key.encrypt(data_bytes, _oaep())


def rsa_decrypt(ciphertext, private_key):
    try:
        return private_key.decrypt(ciphertext, _oaep())
    except ValueError as exc:
        raise ValueError("RSA decryption failed: wrong private key or invalid ciphertext.") from exc


def hybrid_encrypt(plaintext, public_key, aes_bits=256):
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    aes_key = aes_generate_key(aes_bits)
    nonce, ciphertext = aes_gcm_encrypt(plaintext, aes_key)
    wrapped_key = rsa_encrypt(aes_key, public_key)
    return wrapped_key, nonce, ciphertext


def hybrid_decrypt(wrapped_key, nonce, ciphertext, private_key):
    aes_key = rsa_decrypt(wrapped_key, private_key)
    return aes_gcm_decrypt(ciphertext, aes_key, nonce)


# --- 4. SHA-256 & HMAC ---

def sha256_hex(text):
    h = hashes.Hash(hashes.SHA256())
    h.update(text.encode("utf-8"))
    return h.finalize().hex()


def hmac_sign(message, key):
    if not key:
        raise ValueError("HMAC key cannot be empty.")
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(message.encode("utf-8"))
    return h.finalize().hex()


def hmac_verify(message, key, tag_hex):
    if not key:
        raise ValueError("HMAC key cannot be empty.")
    try:
        tag = bytes.fromhex(tag_hex.strip())
    except ValueError as exc:
        raise ValueError("Invalid hex tag.") from exc
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(message.encode("utf-8"))
    try:
        h.verify(tag)
        return True
    except InvalidSignature:
        return False


# --- 5. OTP (HOTP & TOTP) ---

def otp_new_secret():
    return pyotp.random_base32()


def hotp_code(secret, counter):
    return pyotp.HOTP(secret).at(int(counter))


def hotp_verify(secret, code, counter):
    if not code.isdigit() or len(code) != 6:
        raise ValueError("OTP code must be 6 digits.")
    return pyotp.HOTP(secret).verify(code, counter=int(counter))


def totp_code(secret, for_time=None):
    totp = pyotp.TOTP(secret)
    return totp.now() if for_time is None else totp.at(for_time)


def totp_verify(secret, code, for_time=None, valid_window=0):
    if not code.isdigit() or len(code) != 6:
        raise ValueError("OTP code must be 6 digits.")
    return pyotp.TOTP(secret).verify(code, for_time=for_time, valid_window=valid_window)
