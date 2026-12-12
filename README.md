# Cryptographic Demonstration Application

Interactive **Streamlit** application powered by the pure-Python `data` cryptographic backend for **Security of Information Systems**.

> **Educational & Security Notice:** Classical ciphers and DES are for **educational demonstration only**. No real keys, passwords, or OTP secrets are hardcoded—all modern demos generate random test data at runtime, and AES-256-GCM uses a fresh 96-bit nonce on every encryption.

## Project Structure

- `app.py` — Streamlit UI with Main Menu navigation
- `data/` — Main pure-Python cryptographic backend:
  - `data/classical.py` — Manual Caesar (+ Twist 1, Twist 2, brute-force attack), Monoalphabetic (+ frequency analysis), Vigenere, Playfair, and Columnar Transposition
  - `data/des.py` — Manual bit-level DES with round-by-round trace & official test vector
  - `data/aes.py` — Pure-Python AES-256-GCM (S-box, key expansion, MixColumns, GHASH, CTR)
  - `data/rsa.py` — Pure-Python RSA-2048-OAEP (Miller-Rabin prime generation, MGF1, OAEP padding)
  - `data/hashing.py` — SHA-256 avalanche comparison and HMAC-SHA-256 (`hashlib` / `hmac`)
  - `data/otp.py` — HOTP and TOTP with Base32 encoding and RFC 4226 test vectors
  - `data/demos.py` & `data/runner.py` — Step-by-step demo handlers and JSON request runner
- `test_app.py` — Automated `pytest` suite
- `InfoSec_Study_Guide.pdf` — Study guide with diagrams

## Run & Test

```bash
pip install -r requirements.txt
streamlit run app.py
pytest -v
```
