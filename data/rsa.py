# RSA-OAEP using the established `cryptography` library.

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_BITS = 2048
MAX_MESSAGE = (KEY_BITS // 8) - 2 * 32 - 2  # 190 bytes for 2048-bit + SHA-256
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class RsaError(ValueError):
    pass


def generate_keypair(key_size=KEY_BITS):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return {"private": priv, "public": priv.public_key()}


def oaep_encrypt(keypair, message):
    pub = keypair["public"]
    limit = (pub.key_size // 8) - 2 * 32 - 2
    if not message or len(message) > limit:
        raise RsaError(f"Message must be 1..{limit} bytes for RSA-OAEP-{pub.key_size} (SHA-256).")
    return pub.encrypt(message, _OAEP)


def oaep_decrypt(keypair, ciphertext):
    try:
        return keypair["private"].decrypt(ciphertext, _OAEP)
    except ValueError as exc:
        raise RsaError("RSA-OAEP decryption failed (wrong private key or corrupted ciphertext).") from exc
