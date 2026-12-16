"""Hybrid Encryption: AES-256-GCM for message data + RSA-OAEP for the AES key."""

from data import aes, rsa


def hybrid_encrypt(keypair, plaintext_bytes: bytes) -> dict:
    """Encrypt plaintext with a fresh AES-256-GCM key, and wrap the key with RSA-OAEP."""
    if not plaintext_bytes:
        raise ValueError("Data is required.")
    aes_key = aes.random_bytes(32)
    nonce = aes.random_bytes(12)
    ciphertext = aes.gcm_encrypt(aes_key, nonce, plaintext_bytes)
    wrapped_key = rsa.oaep_encrypt(keypair, aes_key)
    return {
        "aes_key": aes_key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "wrapped_key": wrapped_key,
    }


def hybrid_decrypt(keypair, wrapped_key: bytes, nonce: bytes, ciphertext: bytes) -> dict:
    """Unwrap the AES-256 key with RSA-OAEP, then decrypt the ciphertext with AES-256-GCM."""
    aes_key = rsa.oaep_decrypt(keypair, wrapped_key)
    plaintext = aes.gcm_decrypt(aes_key, nonce, ciphertext)
    return {
        "aes_key": aes_key,
        "plaintext": plaintext,
    }
