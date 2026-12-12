# SHA-256 and HMAC-SHA-256, straight from Python's standard
# "hashlib" and "hmac" modules.

import hashlib
import hmac
import re


def sha256_hex(message):
    return hashlib.sha256(str(message).encode("utf-8")).hexdigest().upper()


def hex_bit_diff(a, b):
    """Count differing bits between two equal-length hex strings."""
    if len(a) != len(b):
        raise ValueError("Hashes differ in length.")
    diff = 0
    for x, y in zip(a, b):
        v = int(x, 16) ^ int(y, 16)
        diff += bin(v).count("1")
    return diff


def hmac_sha256_hex(key_text, message):
    mac = hmac.new(str(key_text).encode("utf-8"), str(message).encode("utf-8"), hashlib.sha256)
    return mac.hexdigest().upper()


def hmac_verify_hex(key_text, message, tag_hex):
    clean = re.sub(r"\s+", "", str(tag_hex or ""))
    if not re.fullmatch(r"[0-9a-fA-F]+", clean) or len(clean) % 2 != 0:
        return False
    expected = bytes.fromhex(clean)
    mac = hmac.new(str(key_text).encode("utf-8"), str(message).encode("utf-8"), hashlib.sha256)
    return hmac.compare_digest(mac.digest(), expected)
