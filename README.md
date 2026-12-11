# Cryptographic Demonstration Application

Standalone interactive **Streamlit** application for the **Security of Information Systems** course project. It demonstrates classical ciphers (implemented manually without cryptographic libraries) alongside modern symmetric, asymmetric, hybrid, hashing, message authentication, and one-time password schemes.

> **Educational & Security Notice:** Classical ciphers and DES are included for **educational demonstration only** and must not be used for real security. No real keys, passwords, or OTP secrets are hardcoded—all modern demonstrations generate random test data at runtime, and AES-GCM generates a fresh 96-bit nonce for every encryption.

## Features

- **Classical Ciphers (`classical_ciphers.py`)** *(Manual implementations, no cryptographic libraries)*
  - **Caesar Cipher** — Shift cipher preserving case and non-letters
  - **Monoalphabetic Substitution** — 26-letter permutation validation and encryption/decryption
  - **Playfair Cipher** — 5×5 matrix (`I`/`J` merged), digraph splitting, and `X`/`Q` padding
  - **Columnar Transposition** — Alphabetical column ordering and rectangular grid padding
- **Symmetric Encryption (`modern_crypto.py`)**
  - **DES-CBC** — Educational demonstration with random 8-byte IV and PKCS#7 padding
  - **AES-GCM** — 128/192/256-bit random keys, fresh 96-bit nonces, and failure demos for **wrong key** and **tampered ciphertext**
- **Asymmetric & Hybrid Encryption (`modern_crypto.py`)**
  - **RSA-OAEP (SHA-256)** — Key generation, direct encryption/decryption, and OAEP payload-size limit check
  - **Hybrid Encryption** — Encrypts arbitrary-length data with **AES-GCM**, wraps the AES key with **RSA-OAEP**, and demonstrates failure with a **wrong private key**
- **Integrity & Authentication (`modern_crypto.py`)**
  - **SHA-256** — Digest generation and bit-change avalanche comparison
  - **HMAC-SHA256** — Tag generation, valid verification, and failure demos for **modified message** and **wrong key**
  - **OTP (HOTP & TOTP)** — Counter-based and time-based codes with **valid**, **invalid**, **expired (out-of-window)**, and **out-of-sync counter** demos

## Project Files

| File | Purpose |
| :--- | :--- |
| `app.py` | Unified Streamlit GUI with Main Menu sidebar |
| `classical_ciphers.py` | Manual implementations of Caesar, Monoalphabetic, Playfair, and Transposition |
| `modern_crypto.py` | DES, AES-GCM, RSA-OAEP, Hybrid Encryption, SHA-256, HMAC, HOTP, and TOTP |
| `test_app.py` | Automated `pytest` suite covering examples and required failure cases |
| `InfoSec_Study_Guide.pdf` | 15-page study guide with diagrams, math examples, and source code walkthrough |
| `requirements.txt` | Python dependencies |

## Setup & Usage

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Locked-Cloud/infosec_cryptographic.git
   cd infosec_cryptographic
   ```

2. **Install dependencies (Python 3.10+):**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application:**
   ```bash
   streamlit run app.py
   ```

4. **Run the automated tests:**
   ```bash
   pytest -v
   ```
