"""Cryptographically Secure Random Number Generator (CSPRNG) using Python's secrets module."""

import secrets
import string

PASSWORD_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"


def random_bytes(num_bytes: int) -> bytes:
    """Return `num_bytes` cryptographically secure random bytes."""
    if not isinstance(num_bytes, int) or num_bytes < 1 or num_bytes > 4096:
        raise ValueError("num_bytes must be an integer between 1 and 4096.")
    return secrets.token_bytes(num_bytes)


def random_hex(num_bytes: int) -> str:
    """Return `num_bytes` cryptographically secure random bytes as uppercase hex."""
    return random_bytes(num_bytes).hex().upper()


def random_urlsafe(num_bytes: int) -> str:
    """Return a URL-safe base64-encoded CSPRNG token from `num_bytes` random bytes."""
    if not isinstance(num_bytes, int) or num_bytes < 1 or num_bytes > 4096:
        raise ValueError("num_bytes must be an integer between 1 and 4096.")
    return secrets.token_urlsafe(num_bytes)


def random_int(min_val: int, max_val: int) -> int:
    """Return a uniform CSPRNG integer in [min_val, max_val] using rejection sampling."""
    if not isinstance(min_val, int) or not isinstance(max_val, int):
        raise ValueError("min_val and max_val must be integers.")
    if min_val > max_val:
        raise ValueError("min_val must be less than or equal to max_val.")
    return min_val + secrets.randbelow(max_val - min_val + 1)


def random_password(length: int = 16, alphabet: str = PASSWORD_ALPHABET) -> str:
    """Return a CSPRNG password of `length` characters chosen uniformly from `alphabet`."""
    if not isinstance(length, int) or length < 1 or length > 256:
        raise ValueError("length must be an integer between 1 and 256.")
    if not alphabet:
        raise ValueError("alphabet must not be empty.")
    return "".join(secrets.choice(alphabet) for _ in range(length))


def bit_balance(data: bytes) -> dict:
    """Count 0-bits and 1-bits in `data`."""
    if not data:
        raise ValueError("data must not be empty.")
    total_bits = len(data) * 8
    ones = sum(byte.bit_count() for byte in data)
    zeros = total_bits - ones
    return {
        "total_bits": total_bits,
        "ones": ones,
        "zeros": zeros,
        "one_ratio": ones / total_bits,
    }
