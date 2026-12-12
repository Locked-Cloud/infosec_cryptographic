# HOTP and TOTP using the established `pyotp` library.

import pyotp

B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
TOTP_STEP = 30


def generate_secret():
    """Return a random Base32 test secret (never hardcode real secrets)."""
    return pyotp.random_base32()


def hotp(secret, counter):
    return pyotp.HOTP(secret).at(int(counter))


def verify_hotp(secret, code, counter):
    clean = str(code or "").strip()
    if not clean.isdigit() or len(clean) != 6:
        return {"valid": False, "reason": "invalid-format"}
    ok = pyotp.HOTP(secret).verify(clean, counter=int(counter))
    return {"valid": bool(ok), "reason": "ok" if ok else "counter-mismatch"}


def totp(secret, unix_time_seconds=None):
    t = pyotp.TOTP(secret, interval=TOTP_STEP)
    return t.now() if unix_time_seconds is None else t.at(unix_time_seconds)


def verify_totp(secret, code, now_sec=None, window=0):
    clean = str(code or "").strip()
    if not clean.isdigit() or len(clean) != 6:
        return {"valid": False, "reason": "invalid-format"}
    ok = pyotp.TOTP(secret, interval=TOTP_STEP).verify(clean, for_time=now_sec, valid_window=window)
    return {"valid": bool(ok), "reason": "ok" if ok else "invalid-or-expired"}
