# RSA-OAEP-2048 (SHA-256) written by hand, like the other ciphers in this
# project: the padding is built step by step and the primes are found with
# the Miller-Rabin test - no cryptographic library.

import hashlib
import hmac
import math
import secrets

KEY_BITS = 2048
PRIME_BITS = KEY_BITS // 2
PUBLIC_EXPONENT = 65537
H_LEN = 32  # SHA-256
K = KEY_BITS // 8  # 256
# OAEP-2048/SHA-256 payload limit: k - 2*hLen - 2 = 190 bytes
MAX_MESSAGE = K - 2 * H_LEN - 2


class RsaError(ValueError):
    pass


def _sieve(limit):
    flags = bytearray([1]) * (limit + 1)
    flags[0] = flags[1] = 0
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i:: i] = bytearray(len(flags[i * i:: i]))
    return [i for i, f in enumerate(flags) if f]


_SMALL_PRIMES = _sieve(1000)


def _is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits):
    while True:
        # top two bits set -> the product of two primes always has 2*bits length; odd
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(candidate):
            return candidate


def generate_keypair():
    """Returns {"n", "e", "d", "p", "q"} - the private parts never leave the backend."""
    while True:
        p = _generate_prime(PRIME_BITS)
        q = _generate_prime(PRIME_BITS)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(PUBLIC_EXPONENT, phi) != 1:
            continue
        d = pow(PUBLIC_EXPONENT, -1, phi)
        return {"n": n, "e": PUBLIC_EXPONENT, "d": d, "p": p, "q": q}


# ---------------- OAEP padding (mask the message before the RSA step) ----------------


def _mgf1(seed, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def _xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_encrypt(keypair, message):
    # EM = 0x00 || masked_seed || masked_db, then RSA-encrypt the whole block
    if len(message) > MAX_MESSAGE:
        raise RsaError(f"message too long for RSA-OAEP-{KEY_BITS} with SHA-256 (limit {MAX_MESSAGE} bytes)")
    l_hash = hashlib.sha256(b"").digest()
    ps = b"\x00" * (K - len(message) - 2 * H_LEN - 2)
    db = l_hash + ps + b"\x01" + message
    seed = secrets.token_bytes(H_LEN)
    masked_db = _xor_bytes(db, _mgf1(seed, K - H_LEN - 1))
    masked_seed = _xor_bytes(seed, _mgf1(masked_db, H_LEN))
    em = b"\x00" + masked_seed + masked_db
    c = pow(int.from_bytes(em, "big"), keypair["e"], keypair["n"])
    return c.to_bytes(K, "big")


def oaep_decrypt(keypair, ciphertext):
    if len(ciphertext) != K:
        raise RsaError("ciphertext must be 256 bytes")
    c = int.from_bytes(ciphertext, "big")
    if c >= keypair["n"]:
        raise RsaError("ciphertext out of range")
    m = pow(c, keypair["d"], keypair["n"])
    em = m.to_bytes(K, "big")
    masked_seed = em[1: 1 + H_LEN]
    masked_db = em[1 + H_LEN:]
    seed = _xor_bytes(masked_seed, _mgf1(masked_db, H_LEN))
    db = _xor_bytes(masked_db, _mgf1(seed, K - H_LEN - 1))
    l_hash = hashlib.sha256(b"").digest()
    valid = hmac.compare_digest(db[:H_LEN], l_hash) and em[0] == 0
    # PS must be all zeros, then a single 0x01 separator, then the message
    sep = db.find(b"\x01", H_LEN)
    if sep == -1 or any(db[H_LEN:sep]):
        valid = False
        sep = H_LEN  # fall back to an empty message so we can still raise below
    message = db[sep + 1:]
    if not valid:
        # one uniform error for every padding failure (never disclose which check failed)
        raise RsaError("OAEP padding check failed")
    return message


# ---------------- public key export (DER) ----------------


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der_integer(value):
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + _der_len(len(body)) + body


def export_spki_der(keypair):
    """RSA public key as DER SubjectPublicKeyInfo (same format the Web Crypto API exports)."""
    alg_id = bytes.fromhex("300d06092a864886f70d0101010500")  # rsaEncryption + NULL
    rsa_seq_body = _der_integer(keypair["n"]) + _der_integer(keypair["e"])
    rsa_seq = b"\x30" + _der_len(len(rsa_seq_body)) + rsa_seq_body
    bit_string = b"\x03" + _der_len(len(rsa_seq) + 1) + b"\x00" + rsa_seq
    spki_body = alg_id + bit_string
    return b"\x30" + _der_len(len(spki_body)) + spki_body


def keypair_from_private(n, e, d):
    return {"n": n, "e": e, "d": d, "p": 0, "q": 0}
