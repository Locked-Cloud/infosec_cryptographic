# Cryptographic Demonstration Application

Interactive **Streamlit** application for **Security of Information Systems**, using manual implementations for classical ciphers and DES, and established libraries (`cryptography`, `hashlib`, `hmac`, `pyotp`) for modern cryptography.

> **Educational & Security Notice:** Classical ciphers and DES are for **educational demonstration only**. No real keys, passwords, or OTP secrets are hardcoded—all modern demos generate random test data at runtime, and AES-GCM uses a fresh 96-bit nonce on every encryption.

## Project Structure

- `app.py` — Streamlit GUI with tabs for Classical Ciphers, DES, AES-GCM, RSA-OAEP, Hybrid Encryption, SHA-256 & HMAC, OTP, and Security Threats
- `data/` — Cryptographic backend modules:
  - `data/classical.py` — Manual Caesar, Monoalphabetic, Playfair, and Columnar Transposition (no crypto libraries)
  - `data/des.py` — Manual bit-level DES supporting 64-bit blocks and multi-block PKCS#7 text
  - `data/aes.py` — AES-128/192/256-GCM via `cryptography`
  - `data/rsa.py` — RSA-2048-OAEP via `cryptography`
  - `data/hashing.py` — SHA-256 and HMAC-SHA-256 via `hashlib` / `hmac`
  - `data/otp.py` — HOTP and TOTP via `pyotp`
- `test_app.py` — Automated `pytest` suite covering all examples and required failure cases

## Setup & Run

```bash
pip install -r requirements.txt
streamlit run app.py
pytest -v
```
