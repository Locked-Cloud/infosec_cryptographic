# RSA-OAEP using the established `cryptography` library.

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_BITS = 2048
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class RsaError(ValueError):
    pass



def generate_keypair(key_size=KEY_BITS):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return {"private": priv, "public": priv.public_key()}


def export_public_pem(keypair):
    return keypair["public"].public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def export_private_pem(keypair):
    return keypair["private"].private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def load_public_pem(pem_text):
    try:
        pub = serialization.load_pem_public_key(pem_text.encode("utf-8"))
        return {"public": pub}
    except Exception as exc:
        raise RsaError("Invalid RSA public key PEM.") from exc


def load_private_pem(pem_text):
    try:
        priv = serialization.load_pem_private_key(pem_text.encode("utf-8"), password=None)
        return {"private": priv, "public": priv.public_key()}
    except Exception as exc:
        raise RsaError("Invalid RSA private key PEM.") from exc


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
