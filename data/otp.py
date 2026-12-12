# HOTP and TOTP one-time passwords. The HMAC-SHA-1 step comes from Python's
# standard "hmac" module; the dynamic truncation and the Base32 encoding are
# written out step by step below. Secrets are generated at runtime as test
# data only, never stored or hardcoded.

import hashlib
import hmac
import re
import secrets

B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
TOTP_STEP = 30  # seconds, standard TOTP time step


def base32_encode(data):
    bits = 0
    value = 0
    out = []
    for b in data:
        value = (value << 8) | b
        bits += 8
        while bits >= 5:
            out.append(B32[(value >> (bits - 5)) & 31])
            bits -= 5
    if bits > 0:
        out.append(B32[(value << (5 - bits)) & 31])
    return "".join(out)


def base32_decode(text):
    clean = re.sub(r"[^A-Z2-7]", "", str(text).upper())
    if not clean:
        raise ValueError("Secret must contain Base32 characters (A-Z, 2-7).")
    bits = 0
    value = 0
    out = bytearray()
    for ch in clean:
        value = (value << 5) | B32.index(ch)
        bits += 5
        if bits >= 8:
            out.append((value >> (bits - 8)) & 0xFF)
            bits -= 8
    return bytes(out)


def generate_secret(num_bytes=20):
    return secrets.token_bytes(num_bytes)


def hotp_trace(secret_bytes, counter, digits=6):
    """RFC 4226 HOTP: dynamic truncation of HMAC-SHA-1 over an 8-byte big-endian counter.
    Returns every intermediate value so the UI can print each step."""
    msg = int(counter).to_bytes(8, "big")
    mac = hmac.new(secret_bytes, msg, hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    bin_code = (
        ((mac[offset] & 0x7F) << 24)
        | (mac[offset + 1] << 16)
        | (mac[offset + 2] << 8)
        | mac[offset + 3]
    )
    code = str(bin_code % (10 ** digits)).zfill(digits)
    return {
        "counter_hex": msg.hex().upper(),
        "hmac_hex": mac.hex().upper(),
        "offset": offset,
        "bin": bin_code,
        "code": code,
    }


def hotp(secret_bytes, counter, digits=6):
    return hotp_trace(secret_bytes, counter, digits)["code"]


def totp(secret_bytes, unix_time_seconds, digits=6, step=TOTP_STEP):
    """RFC 6238 TOTP: HOTP over floor(unixTime / 30)."""
    return hotp(secret_bytes, int(unix_time_seconds) // step, digits)


def verify_totp(secret_bytes, code, now_sec, window=1, digits=6, step=TOTP_STEP):
    """Verify a TOTP code with a +-window tolerance (default 1 step = 30s each side).
    Returns the matched offset in steps, or a (False, reason) pair."""
    clean = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d+", clean):
        return {"valid": False, "reason": "invalid-format"}
    if len(clean) != digits:
        return {"valid": False, "reason": "wrong-length"}
    base_counter = int(now_sec) // step
    for off in range(-window, window + 1):
        candidate = hotp(secret_bytes, base_counter + off, digits)
        if candidate == clean:
            return {"valid": True, "offset": off}
    return {"valid": False, "reason": "no-match"}
