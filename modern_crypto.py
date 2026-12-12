"""Modern cryptography using standard and established libraries."""

import hashlib
import hmac
import os

import pyotp
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --- 1. DES (Educational Only) ---

def des_encrypt(plaintext, key):
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    if len(key) != 8:
        raise ValueError("DES key must be 8 bytes (16 hex characters).")
    iv = os.urandom(8)
    ciphertext = DES.new(key, DES.MODE_CBC, iv=iv).encrypt(pad(plaintext.encode(), 8))
    return iv, ciphertext


def des_decrypt(ciphertext, key, iv):
    try:
        raw = DES.new(key, DES.MODE_CBC, iv=iv).decrypt(ciphertext)
        return unpad(raw, 8).decode()
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("DES decryption failed.") from exc


# --- 2. AES-GCM ---

def aes_generate_key(bits=256):
    return AESGCM.generate_key(bit_length=bits)


def aes_gcm_encrypt(plaintext, key):
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    nonce = os.urandom(12)  # Fresh 96-bit nonce per encryption
    return nonce, AESGCM(key).encrypt(nonce, plaintext.encode(), None)


def aes_gcm_decrypt(ciphertext, key, nonce):
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode()
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("AES-GCM decryption failed: wrong key or modified ciphertext.") from exc


# --- 3. RSA-OAEP & Hybrid Encryption ---

_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_generate_keys(key_size=2048):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return priv, priv.public_key()


def rsa_encrypt(data_bytes, public_key):
    limit = (public_key.key_size // 8) - 2 * 32 - 2  # 190 bytes for 2048-bit + SHA-256
    if not data_bytes or len(data_bytes) > limit:
        raise ValueError(f"RSA input must be 1..{limit} bytes. Use Hybrid Encryption for larger data.")
    return public_key.encrypt(data_bytes, _OAEP)


def rsa_decrypt(ciphertext, private_key):
    try:
        return private_key.decrypt(ciphertext, _OAEP)
    except ValueError as exc:
        raise ValueError("RSA decryption failed: wrong private key or invalid ciphertext.") from exc


def hybrid_encrypt(plaintext, public_key, aes_bits=256):
    aes_key = aes_generate_key(aes_bits)
    nonce, ciphertext = aes_gcm_encrypt(plaintext, aes_key)
    wrapped_key = rsa_encrypt(aes_key, public_key)
    return wrapped_key, nonce, ciphertext


def hybrid_decrypt(wrapped_key, nonce, ciphertext, private_key):
    aes_key = rsa_decrypt(wrapped_key, private_key)
    return aes_gcm_decrypt(ciphertext, aes_key, nonce)


# --- 4. SHA-256 & HMAC ---

def sha256_hex(text):
    return hashlib.sha256(text.encode()).hexdigest()


def hmac_sign(message, key):
    if not key:
        raise ValueError("HMAC key cannot be empty.")
    return hmac.new(key, message.encode(), hashlib.sha256).hexdigest()


def hmac_verify(message, key, tag_hex):
    if not key:
        raise ValueError("HMAC key cannot be empty.")
    return hmac.compare_digest(hmac_sign(message, key), tag_hex.strip().lower())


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
