"""Simple Streamlit UI for the Cryptographic Demonstration Application."""

import datetime as dt
import os

import streamlit as st

from classical_ciphers import (
    caesar_decrypt,
    caesar_encrypt,
    mono_decrypt,
    mono_encrypt,
    playfair_decrypt,
    playfair_encrypt,
    random_mono_key,
    transposition_decrypt,
    transposition_encrypt,
)
from modern_crypto import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    aes_generate_key,
    des_decrypt,
    des_encrypt,
    hmac_sign,
    hmac_verify,
    hotp_code,
    hotp_verify,
    hybrid_decrypt,
    hybrid_encrypt,
    otp_new_secret,
    rsa_decrypt,
    rsa_encrypt,
    rsa_generate_keys,
    sha256_hex,
    totp_code,
    totp_verify,
)

st.set_page_config(page_title="Crypto Demo App", page_icon="🔐", layout="wide")


def show_classical():
    st.header("Classical Ciphers")
    algo = st.selectbox("Algorithm", ["Caesar", "Monoalphabetic", "Playfair", "Transposition"])

    if algo == "Caesar":
        text = st.text_area("Message", "Attack at dawn!")
        shift = st.number_input("Shift", value=3, step=1)
        if st.button("Encrypt & Decrypt"):
            try:
                ct = caesar_encrypt(text, shift)
                pt = caesar_decrypt(ct, shift)
                st.code(f"Ciphertext: {ct}\nRecovered:  {pt}")
            except ValueError as e:
                st.error(str(e))

    elif algo == "Monoalphabetic":
        if "mono_key" not in st.session_state:
            st.session_state["mono_key"] = "QWERTYUIOPASDFGHJKLZXCVBNM"
        st.button("Random Key", on_click=lambda: st.session_state.update(mono_key=random_mono_key()))
        key = st.text_input("26-Letter Key", key="mono_key")
        text = st.text_area("Message", "Information Security")
        if st.button("Encrypt & Decrypt"):
            try:
                ct = mono_encrypt(text, key)
                pt = mono_decrypt(ct, key)
                st.code(f"Ciphertext: {ct}\nRecovered:  {pt}")
            except ValueError as e:
                st.error(str(e))

    elif algo == "Playfair":
        keyword = st.text_input("Keyword", "MONARCHY")
        text = st.text_area("Message", "BALLOON")
        if st.button("Encrypt & Decrypt"):
            try:
                ct, grid, pairs = playfair_encrypt(text, keyword)
                pt = playfair_decrypt(ct, keyword)
                st.code(f"Digraphs:   {' '.join(pairs)}\nCiphertext: {ct}\nRecovered:  {pt}")
                st.text("\n".join(" ".join(row) for row in grid))
            except ValueError as e:
                st.error(str(e))

    elif algo == "Transposition":
        key = st.text_input("Key", "ZEBRAS")
        text = st.text_area("Message", "WE ARE DISCOVERED")
        strip_pad = st.checkbox("Strip padding on decrypt", value=False)
        if st.button("Encrypt & Decrypt"):
            try:
                ct = transposition_encrypt(text, key)
                pt = transposition_decrypt(ct, key, strip_padding=strip_pad)
                st.code(f"Ciphertext: {ct}\nRecovered:  {pt}")
            except ValueError as e:
                st.error(str(e))


def show_des_aes():
    st.header("DES & AES-GCM")
    tab1, tab2 = st.tabs(["DES", "AES-GCM"])

    with tab1:
        if "des_key" not in st.session_state:
            st.session_state["des_key"] = os.urandom(8).hex()
        st.button("New Key", on_click=lambda: st.session_state.update(des_key=os.urandom(8).hex()))
        key_hex = st.text_input("8-Byte Key (Hex)", key="des_key")
        text = st.text_area("Plaintext", "DES Test Message", key="des_text")
        if st.button("Encrypt & Decrypt (DES)"):
            try:
                key = bytes.fromhex(key_hex)
                iv, ct = des_encrypt(text, key)
                pt = des_decrypt(ct, key, iv)
                st.code(f"IV:         {iv.hex()}\nCiphertext: {ct.hex()}\nRecovered:  {pt}")
            except ValueError as e:
                st.error(str(e))

    with tab2:
        bits = st.selectbox("Key Size (bits)", [128, 192, 256], index=2)
        text = st.text_area("Plaintext", "AES-GCM Test Message", key="aes_text")
        if st.button("Encrypt (AES-GCM)"):
            try:
                key = aes_generate_key(bits)
                nonce, ct = aes_gcm_encrypt(text, key)
                st.session_state["aes_data"] = (key, nonce, ct)
            except ValueError as e:
                st.error(str(e))

        if "aes_data" in st.session_state:
            key, nonce, ct = st.session_state["aes_data"]
            st.code(f"Key:        {key.hex()}\nNonce:      {nonce.hex()}\nCiphertext: {ct.hex()}")
            c1, c2, c3 = st.columns(3)
            if c1.button("Decrypt (Valid Key)"):
                try:
                    st.success(aes_gcm_decrypt(ct, key, nonce))
                except ValueError as e:
                    st.error(str(e))
            if c2.button("Test Wrong Key"):
                try:
                    aes_gcm_decrypt(ct, aes_generate_key(len(key) * 8), nonce)
                except ValueError as e:
                    st.error(str(e))
            if c3.button("Tamper Ciphertext"):
                bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
                try:
                    aes_gcm_decrypt(bad_ct, key, nonce)
                except ValueError as e:
                    st.error(str(e))


def show_rsa_hybrid():
    st.header("RSA-OAEP & Hybrid Encryption")
    if "rsa_keys" not in st.session_state:
        st.session_state["rsa_keys"] = rsa_generate_keys()
        st.session_state["wrong_rsa"] = rsa_generate_keys()

    priv, pub = st.session_state["rsa_keys"]
    wrong_priv, _ = st.session_state["wrong_rsa"]

    tab1, tab2 = st.tabs(["RSA-OAEP", "Hybrid (AES-GCM + RSA-OAEP)"])

    with tab1:
        msg = st.text_area("Short Message", "Short RSA secret")
        c1, c2 = st.columns(2)
        if c1.button("Encrypt & Decrypt (RSA)"):
            try:
                ct = rsa_encrypt(msg.encode("utf-8"), pub)
                pt = rsa_decrypt(ct, priv).decode("utf-8")
                st.code(f"Ciphertext (hex): {ct.hex()[:80]}...\nRecovered:        {pt}")
            except ValueError as e:
                st.error(str(e))
        if c2.button("Test Oversized Message"):
            try:
                rsa_encrypt(b"A" * 300, pub)
            except ValueError as e:
                st.error(str(e))

    with tab2:
        long_msg = st.text_area("Message (any length)", "Hybrid encryption test payload " * 5)
        if st.button("Encrypt (Hybrid)"):
            try:
                st.session_state["hyb_data"] = hybrid_encrypt(long_msg, pub)
            except ValueError as e:
                st.error(str(e))

        if "hyb_data" in st.session_state:
            wrapped_key, nonce, ct = st.session_state["hyb_data"]
            st.code(f"Wrapped AES Key: {wrapped_key.hex()[:64]}...\nNonce:           {nonce.hex()}\nCiphertext:      {ct.hex()}")
            c1, c2 = st.columns(2)
            if c1.button("Decrypt (Correct Private Key)"):
                try:
                    st.success(hybrid_decrypt(wrapped_key, nonce, ct, priv))
                except ValueError as e:
                    st.error(str(e))
            if c2.button("Decrypt (Wrong Private Key)"):
                try:
                    hybrid_decrypt(wrapped_key, nonce, ct, wrong_priv)
                except ValueError as e:
                    st.error(str(e))


def show_hash_hmac():
    st.header("SHA-256 & HMAC")
    tab1, tab2 = st.tabs(["SHA-256", "HMAC"])

    with tab1:
        a = st.text_input("Input A", "Security")
        b = st.text_input("Input B", "security")
        if st.button("Compare SHA-256"):
            ha, hb = sha256_hex(a), sha256_hex(b)
            diff = sum(1 for x, y in zip(ha, hb) if x != y)
            st.code(f"SHA-256(A): {ha}\nSHA-256(B): {hb}\nChanged Hex Chars: {diff}/64")

    with tab2:
        if "hmac_key" not in st.session_state:
            st.session_state["hmac_key"] = os.urandom(32)
        msg = st.text_input("Message", "Transfer $100")
        if st.button("Generate HMAC"):
            key = st.session_state["hmac_key"]
            st.session_state["hmac_saved"] = (msg, key, hmac_sign(msg, key))

        if "hmac_saved" in st.session_state:
            saved_msg, saved_key, tag = st.session_state["hmac_saved"]
            st.code(f"HMAC Tag: {tag}")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify Valid"):
                st.success("Valid HMAC" if hmac_verify(saved_msg, saved_key, tag) else "Invalid")
            if c2.button("Modify Message"):
                if not hmac_verify(saved_msg + "!", saved_key, tag):
                    st.error("Failed: message was modified")
            if c3.button("Wrong Key"):
                if not hmac_verify(saved_msg, os.urandom(32), tag):
                    st.error("Failed: wrong secret key")


def show_otp():
    st.header("OTP (TOTP & HOTP)")
    if "otp_secret" not in st.session_state:
        st.session_state["otp_secret"] = otp_new_secret()
    st.button("New Secret", on_click=lambda: st.session_state.update(otp_secret=otp_new_secret()))
    secret = st.text_input("Shared Base32 Secret", key="otp_secret")

    tab1, tab2 = st.tabs(["TOTP", "HOTP"])

    with tab1:
        try:
            current = totp_code(secret)
            st.write(f"Current TOTP Code: **{current}**")
            code = st.text_input("Enter 6-Digit Code", current, key="totp_in")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify TOTP"):
                st.success("Valid code") if totp_verify(secret, code) else st.error("Invalid code")
            if c2.button("Test Invalid Code"):
                bad = "000000" if current != "000000" else "999999"
                if not totp_verify(secret, bad):
                    st.error(f"Rejected invalid code: {bad}")
            if c3.button("Test Expired Code"):
                now = dt.datetime.now(dt.timezone.utc)
                old = totp_code(secret, for_time=now - dt.timedelta(seconds=120))
                if not totp_verify(secret, old, for_time=now):
                    st.error(f"Rejected expired code: {old}")
        except Exception as e:
            st.error(str(e))

    with tab2:
        try:
            counter = st.number_input("Counter", min_value=0, value=0, step=1)
            valid = hotp_code(secret, counter)
            st.write(f"HOTP Code at counter {int(counter)}: **{valid}**")
            code = st.text_input("Enter 6-Digit Code", valid, key="hotp_in")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify HOTP"):
                st.success("Valid code") if hotp_verify(secret, code, counter) else st.error("Invalid code")
            if c2.button("Test Invalid HOTP"):
                bad = "000000" if valid != "000000" else "999999"
                if not hotp_verify(secret, bad, counter):
                    st.error(f"Rejected invalid code: {bad}")
            if c3.button("Test Wrong Counter"):
                if not hotp_verify(secret, valid, counter + 5):
                    st.error(f"Rejected out-of-sync code at counter {int(counter) + 5}")
        except Exception as e:
            st.error(str(e))


PAGES = {
    "Classical Ciphers": show_classical,
    "DES & AES-GCM": show_des_aes,
    "RSA-OAEP & Hybrid": show_rsa_hybrid,
    "SHA-256 & HMAC": show_hash_hmac,
    "OTP (HOTP & TOTP)": show_otp,
}

st.sidebar.title("Main Menu")
choice = st.sidebar.radio("Select Module", list(PAGES.keys()))
PAGES[choice]()
