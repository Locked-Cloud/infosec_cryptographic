"""Simple Streamlit GUI powered by the pure-Python `data` package."""

import json
import streamlit as st

from data.des import DES_TEST
from data.runner import run_request

st.set_page_config(page_title="Crypto Demo", page_icon="🔐", layout="centered")
st.title("Cryptographic Demo")


def show(req):
    res = run_request(json.dumps(req))
    if "error" in res:
        st.error(res["error"])
        return
    lines = [("  " if x.get("indent") else "") + x["text"] for x in res.get("lines", [])]
    st.code("\n".join(lines))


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
        show({"demo": "classical", "cipher": cipher, "action": action, "text": text, "key": key})

with tabs[1]:
    action = st.radio("Action", ["encrypt", "decrypt"], horizontal=True, key="des_act")
    text = st.text_input("Block (16 hex or <=8 chars)", DES_TEST["plaintext"], key="des_text")
    key = st.text_input("Key (16 hex)", DES_TEST["key"], key="des_key")
    if st.button("Run DES", key="des_btn"):
        show({"demo": "des", "action": action, "text": text, "key": key})

with tabs[2]:
    msg = st.text_area("Message", "Authenticated AES-256-GCM test", key="aes_msg")
    if st.button("Run AES-GCM", key="aes_btn"):
        show({"demo": "aes", "message": msg})

with tabs[3]:
    msg = st.text_area("Message (max 190 bytes)", "Short RSA secret", key="rsa_msg")
    if st.button("Run RSA-OAEP", key="rsa_btn"):
        show({"demo": "rsa", "message": msg})

with tabs[4]:
    msg = st.text_area("Data (any length)", "Hybrid encryption test payload " * 3, key="hyb_msg")
    if st.button("Run Hybrid", key="hyb_btn"):
        show({"demo": "hybrid", "message": msg})

with tabs[5]:
    msg = st.text_input("Message", "Security of Information Systems", key="hash_msg")
    key = st.text_input("HMAC Key", "demo-secret-key", key="hash_key")
    if st.button("Run Hash & HMAC", key="hash_btn"):
        show({"demo": "hash", "message": msg, "key": key})

with tabs[6]:
    c1, c2 = st.columns(2)
    if c1.button("Run HOTP & TOTP", key="otp_run"):
        show({"demo": "otp", "action": "run"})
    if c2.button("Verify RFC 4226", key="otp_rfc"):
        show({"demo": "otp", "action": "rfc"})
