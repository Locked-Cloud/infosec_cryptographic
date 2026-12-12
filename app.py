"""Simple Streamlit GUI calling the pure-Python `data` modules directly."""

import base64
import re
import time

import streamlit as st

from data import aes, classical, des, hashing, otp, rsa

st.set_page_config(page_title="Crypto Demo", page_icon="🔐", layout="centered")
st.title("Cryptographic Demo")

tabs = st.tabs(["Classical", "DES", "AES-GCM", "RSA", "Hybrid", "Hash & HMAC", "OTP"])

with tabs[0]:
    cipher = st.selectbox(
        "Cipher",
        ["caesar", "caesar_t1", "caesar_t2", "mono", "vigenere", "playfair", "transp"],
    )
    actions = ["encrypt", "decrypt", "attack"] if cipher in ("caesar", "mono") else ["encrypt", "decrypt"]
    action = st.radio("Action", actions, horizontal=True)
    text = st.text_area("Text", "Attack at dawn!", key="cl_text")
    key = ""
    if cipher not in ("caesar_t1", "caesar_t2") and action != "attack":
        key = st.text_input("Key / Shift", "3" if cipher == "caesar" else "", key="cl_key")

    if st.button("Run", key="cl_btn"):
        try:
            if not text.strip():
                raise ValueError("Text is required.")
            if cipher == "caesar":
                if action == "attack":
                    st.code("\n".join(f"shift {s:2d}: {classical.caesar_decrypt(text, s)}" for s in range(26)))
                else:
                    k = int(key)
                    out = classical.caesar_encrypt(text, k) if action == "encrypt" else classical.caesar_decrypt(text, k)
                    back = classical.caesar_decrypt(out, k) if action == "encrypt" else classical.caesar_encrypt(out, k)
                    st.code(f"Result:    {out}\nRoundtrip: {back}")
            elif cipher in ("caesar_t1", "caesar_t2"):
                enc = classical.caesar_twist1_encrypt if cipher == "caesar_t1" else classical.caesar_twist2_encrypt
                dec = classical.caesar_twist1_decrypt if cipher == "caesar_t1" else classical.caesar_twist2_decrypt
                out = enc(text) if action == "encrypt" else dec(text)
                back = dec(out) if action == "encrypt" else enc(out)
                st.code(f"Result:    {out}\nRoundtrip: {back}")
            elif cipher == "mono":
                if action == "attack":
                    res = classical.frequency_analysis(text)
                    st.code(f"Ranked:  {''.join(res['ranked'])}\nGuessed: {res['guessed_text']}")
                else:
                    k = key.strip() or (classical.generate_mono_key() if action == "encrypt" else "")
                    out = classical.mono_encrypt(text, k) if action == "encrypt" else classical.mono_decrypt(text, k)
                    back = classical.mono_decrypt(out, k) if action == "encrypt" else classical.mono_encrypt(out, k)
                    st.code(f"Key:       {k.upper()}\nResult:    {out}\nRoundtrip: {back}")
            elif cipher == "vigenere":
                out = classical.vigenere_encrypt(text, key) if action == "encrypt" else classical.vigenere_decrypt(text, key)
                back = classical.vigenere_decrypt(out, key) if action == "encrypt" else classical.vigenere_encrypt(out, key)
                st.code(f"Result:    {out}\nRoundtrip: {back}")
            elif cipher == "playfair":
                if not key.strip():
                    raise ValueError("Keyword is required.")
                out = classical.playfair_encrypt(text, key) if action == "encrypt" else classical.playfair_decrypt(text, key)
                back = classical.playfair_decrypt(out, key) if action == "encrypt" else classical.playfair_encrypt(out, key)
                st.code(f"Result:    {out}\nRoundtrip: {back}")
            elif cipher == "transp":
                if action == "encrypt":
                    res = classical.transposition_encrypt(text, key)
                    back = classical.transposition_decrypt(res["cipher"], key)
                    st.code(f"Ciphertext: {res['cipher']}\nRoundtrip:  {back}")
                else:
                    st.code(f"Plaintext: {classical.transposition_decrypt(text, key)}")
        except Exception as e:
            st.error(str(e))

with tabs[1]:
    action = st.radio("Action", ["encrypt", "decrypt"], horizontal=True, key="des_act")
    text = st.text_input("Block (16 hex or <=8 chars)", des.DES_TEST["plaintext"], key="des_text")
    key = st.text_input("Key (16 hex)", des.DES_TEST["key"], key="des_key")
    if st.button("Run DES", key="des_btn"):
        try:
            s = text.strip()
            block = s.upper() if re.fullmatch(r"[0-9a-fA-F]{16}", s) else des.text_to_hex_block(s)
            if not re.fullmatch(r"[0-9a-fA-F]{16}", key.strip()):
                raise ValueError("Key must be 16 hex digits.")
            if action == "encrypt":
                res = des.des_encrypt_block_hex(block, key)
                back = des.des_decrypt_block_hex(res["ciphertext"], key)["plaintext"]
                st.code(f"Input:      {block}\nCiphertext: {res['ciphertext']}\nRecovered:  {back}")
            else:
                res = des.des_decrypt_block_hex(block, key)
                st.code(f"Ciphertext: {block}\nPlaintext:  {res['plaintext']}")
        except Exception as e:
            st.error(str(e))

with tabs[2]:
    msg = st.text_area("Message", "Authenticated AES-256-GCM test", key="aes_msg")
    if st.button("Run AES-GCM", key="aes_btn"):
        try:
            data_bytes = msg.encode("utf-8")
            if not data_bytes:
                raise ValueError("Message is required.")
            k = aes.random_bytes(32)
            nonce = aes.random_bytes(12)
            ct = aes.gcm_encrypt(k, nonce, data_bytes)
            ok_text = aes.gcm_decrypt(k, nonce, ct).decode("utf-8")

            try:
                aes.gcm_decrypt(aes.random_bytes(32), nonce, ct)
                wrong_msg = "unexpected success"
            except ValueError as e:
                wrong_msg = f"rejected ({e})"

            bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
            try:
                aes.gcm_decrypt(k, nonce, bad_ct)
                tamper_msg = "unexpected success"
            except ValueError as e:
                tamper_msg = f"rejected ({e})"

            st.code(
                f"Key (hex):       {k.hex().upper()}\n"
                f"Nonce (hex):     {nonce.hex().upper()}\n"
                f"Ciphertext+Tag:  {ct.hex().upper()}\n"
                f"Decrypted:       {ok_text}\n"
                f"Wrong key test:  {wrong_msg}\n"
                f"Tamper test:     {tamper_msg}"
            )
        except Exception as e:
            st.error(str(e))


def _rsa_keys():
    if "kp" not in st.session_state:
        st.session_state["kp"] = rsa.generate_keypair()
        st.session_state["wrong_kp"] = rsa.generate_keypair()
    return st.session_state["kp"], st.session_state["wrong_kp"]


with tabs[3]:
    msg = st.text_area("Message (max 190 bytes)", "Short RSA secret", key="rsa_msg")
    if st.button("Run RSA-OAEP", key="rsa_btn"):
        try:
            kp, wrong_kp = _rsa_keys()
            ct = rsa.oaep_encrypt(kp, msg.encode("utf-8"))
            ok_text = rsa.oaep_decrypt(kp, ct).decode("utf-8")

            try:
                rsa.oaep_decrypt(wrong_kp, ct)
                wrong_msg = "unexpected success"
            except rsa.RsaError as e:
                wrong_msg = f"rejected ({e})"

            try:
                rsa.oaep_encrypt(kp, bytes(200))
                size_msg = "unexpected success"
            except rsa.RsaError as e:
                size_msg = f"rejected ({e})"

            st.code(
                f"Ciphertext (B64): {base64.b64encode(ct).decode()}\n"
                f"Decrypted:        {ok_text}\n"
                f"Wrong key test:   {wrong_msg}\n"
                f"200-byte test:    {size_msg}"
            )
        except Exception as e:
            st.error(str(e))

with tabs[4]:
    msg = st.text_area("Data (any length)", "Hybrid encryption test payload " * 3, key="hyb_msg")
    if st.button("Run Hybrid", key="hyb_btn"):
        try:
            kp, wrong_kp = _rsa_keys()
            data_bytes = msg.encode("utf-8")
            if not data_bytes:
                raise ValueError("Data is required.")
            aes_key = aes.random_bytes(32)
            nonce = aes.random_bytes(12)
            ct = aes.gcm_encrypt(aes_key, nonce, data_bytes)
            wrapped = rsa.oaep_encrypt(kp, aes_key)

            unwrapped = rsa.oaep_decrypt(kp, wrapped)
            ok_text = aes.gcm_decrypt(unwrapped, nonce, ct).decode("utf-8")

            try:
                rsa.oaep_decrypt(wrong_kp, wrapped)
                wrong_msg = "unexpected success"
            except rsa.RsaError as e:
                wrong_msg = f"rejected ({e})"

            st.code(
                f"Wrapped AES Key (B64): {base64.b64encode(wrapped).decode()[:64]}...\n"
                f"Nonce (hex):           {nonce.hex().upper()}\n"
                f"Ciphertext+Tag (hex):  {ct.hex().upper()}\n"
                f"Decrypted:             {ok_text}\n"
                f"Wrong private key:     {wrong_msg}"
            )
        except Exception as e:
            st.error(str(e))

with tabs[5]:
    msg = st.text_input("Message", "Security of Information Systems", key="hash_msg")
    key = st.text_input("HMAC Key", "demo-secret-key", key="hash_key")
    if st.button("Run Hash & HMAC", key="hash_btn"):
        try:
            if not msg or not key:
                raise ValueError("Message and HMAC key are required.")
            d1 = hashing.sha256_hex(msg)
            flipped = ("X" if msg[0] != "X" else "x") + msg[1:]
            d2 = hashing.sha256_hex(flipped)
            diff = hashing.hex_bit_diff(d1, d2)

            tag = hashing.hmac_sha256_hex(key, msg)
            v_ok = hashing.hmac_verify_hex(key, msg, tag)
            v_msg = hashing.hmac_verify_hex(key, flipped, tag)
            v_key = hashing.hmac_verify_hex(key + "x", msg, tag)

            st.code(
                f"SHA-256(msg):     {d1}\n"
                f"SHA-256(flipped): {d2}\n"
                f"Avalanche diff:   {diff} / 256 bits\n"
                f"HMAC-SHA-256:     {tag}\n"
                f"Verify valid:     {v_ok}\n"
                f"Verify tampered:  {v_msg}\n"
                f"Verify wrong key: {v_key}"
            )
        except Exception as e:
            st.error(str(e))

with tabs[6]:
    c1, c2 = st.columns(2)
    if c1.button("Run HOTP & TOTP", key="otp_run"):
        secret = otp.generate_secret(20)
        now = int(time.time())
        hotp0 = otp.hotp(secret, 0)
        code = otp.totp(secret, now)
        wrong = "000001" if code == "000000" else "000000"
        expired = otp.totp(secret, now - 5 * otp.TOTP_STEP)
        st.code(
            f"Test Secret (Base32): {otp.base32_encode(secret)}\n"
            f"HOTP (counter=0):     {hotp0}\n"
            f"TOTP (now):           {code}\n"
            f"Verify valid:         {otp.verify_totp(secret, code, now)}\n"
            f"Verify invalid ({wrong}): {otp.verify_totp(secret, wrong, now)}\n"
            f"Verify expired:       {otp.verify_totp(secret, expired, now)}"
        )
    if c2.button("Verify RFC 4226", key="otp_rfc"):
        secret = b"12345678901234567890"
        expected = ["755224", "287082", "359152", "969429", "338314"]
        lines = [f"counter {i}: {otp.hotp(secret, i)} == {exp}" for i, exp in enumerate(expected)]
        st.code("\n".join(lines))
