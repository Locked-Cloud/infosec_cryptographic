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
        ["caesar", "mono", "playfair", "transp"],
    )
    actions = ["encrypt", "decrypt", "attack"] if cipher in ("caesar", "mono") else ["encrypt", "decrypt"]
    action = st.radio("Action", actions, horizontal=True)
    text = st.text_area("Text", "Attack at dawn!", key="cl_text")
    key = ""
    if action != "attack":
        key = st.text_input("Shift (k)" if cipher == "caesar" else "Key", "3" if cipher == "caesar" else "", key="cl_key")

    if cipher == "caesar":
        alpha = " ".join(classical.ALPHABET)
        if key.strip().lstrip("+-").isdigit():
            k_vis = ((int(key) % 26) + 26) % 26
            shifted = " ".join(classical.ALPHABET[(i + k_vis) % 26] for i in range(26))
            st.code(f"Plain : {alpha}\nShift : {shifted}")
        else:
            st.code(f"Alphabet: {alpha}")
    elif cipher == "mono":
        st.code(f"Alphabet: {' '.join(classical.ALPHABET)}")
    elif cipher == "playfair":
        st.code(f"Playfair Alphabet (I/J merged): {' '.join(classical.PF_ALPHABET)}")
    elif cipher == "transp":
        st.code(f"Alphabet: {' '.join(classical.ALPHABET)}")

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
            elif cipher == "mono":
                if action == "attack":
                    res = classical.frequency_analysis(text)
                    st.code(f"Ranked:  {''.join(res['ranked'])}\nGuessed: {res['guessed_text']}")
                else:
                    k = key.strip() or (classical.generate_mono_key() if action == "encrypt" else "")
                    out = classical.mono_encrypt(text, k) if action == "encrypt" else classical.mono_decrypt(text, k)
                    back = classical.mono_decrypt(out, k) if action == "encrypt" else classical.mono_encrypt(out, k)
                    st.code(
                        f"Plain:     {' '.join(classical.ALPHABET)}\n"
                        f"Key:       {' '.join(k.upper())}\n"
                        f"Result:    {out}\n"
                        f"Roundtrip: {back}"
                    )
            elif cipher == "playfair":
                if not key.strip():
                    raise ValueError("Keyword is required.")
                square = classical.playfair_square(key)
                out = classical.playfair_encrypt(text, key) if action == "encrypt" else classical.playfair_decrypt(text, key)
                back = classical.playfair_decrypt(out, key) if action == "encrypt" else classical.playfair_encrypt(out, key)
                grid_txt = "\n".join(" ".join(row) for row in square)
                st.code(f"5x5 Key Square:\n{grid_txt}\n\nResult:    {out}\nRoundtrip: {back}")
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
    aes_act = st.radio("Action", ["encrypt", "decrypt", "block vector"], horizontal=True, key="aes_act")
    st.session_state.setdefault("aes_key", aes.random_bytes(32).hex().upper())
    if aes_act == "encrypt":
        if st.button("New 32-Byte Key", key="aes_new_key"):
            st.session_state["aes_key"] = aes.random_bytes(32).hex().upper()
        key_hex = st.text_input("AES-256 Key (64 hex)", value=st.session_state["aes_key"], key="aes_key_in")
        msg = st.text_area("Plaintext", "Authenticated AES-256-GCM test", key="aes_msg")
        if st.button("Run AES-GCM Encrypt", key="aes_btn"):
            try:
                data_bytes = msg.encode("utf-8")
                if not data_bytes:
                    raise ValueError("Plaintext is required.")
                k = bytes.fromhex(key_hex.strip())
                nonce = aes.random_bytes(12)  # fresh 96-bit nonce per encryption
                out = aes.gcm_encrypt(k, nonce, data_bytes)
                ct, tag = out[:-16], out[-16:]
                ok_text = aes.gcm_decrypt(k, nonce, out).decode("utf-8")

                try:
                    aes.gcm_decrypt(aes.random_bytes(32), nonce, out)
                    wrong_msg = "unexpected success"
                except ValueError as e:
                    wrong_msg = f"rejected ({e})"

                bad_out = bytes([out[0] ^ 1]) + out[1:]
                try:
                    aes.gcm_decrypt(k, nonce, bad_out)
                    tamper_msg = "unexpected success"
                except ValueError as e:
                    tamper_msg = f"rejected ({e})"

                st.code(
                    f"Key (32B hex):   {k.hex().upper()}\n"
                    f"Nonce (12B hex): {nonce.hex().upper()}\n"
                    f"Ciphertext:      {ct.hex().upper()}\n"
                    f"Auth Tag (16B):  {tag.hex().upper()}\n"
                    f"Ciphertext+Tag:  {out.hex().upper()}\n"
                    f"Decrypted:       {ok_text}\n"
                    f"Wrong key test:  {wrong_msg}\n"
                    f"Tamper test:     {tamper_msg}"
                )
            except Exception as e:
                st.error(str(e))
    elif aes_act == "decrypt":
        key_hex = st.text_input("AES-256 Key (64 hex)", value=st.session_state["aes_key"], key="aes_dec_key")
        nonce_hex = st.text_input("Nonce (24 hex / 12 bytes)", "", key="aes_dec_nonce")
        ct_hex = st.text_area("Ciphertext+Tag (hex)", "", key="aes_dec_ct")
        if st.button("Run AES-GCM Decrypt", key="aes_dec_btn"):
            try:
                k = bytes.fromhex(key_hex.strip())
                nonce = bytes.fromhex(nonce_hex.strip())
                data_in = bytes.fromhex(ct_hex.strip())
                plain = aes.gcm_decrypt(k, nonce, data_in).decode("utf-8")
                st.code(f"Decrypted Plaintext: {plain}")
            except Exception as e:
                st.error(str(e))
    else:
        if st.button("Verify AES-256 Block Vector", key="aes_vec_btn"):
            words = aes.key_expansion(bytes(range(32)))
            block_hex = "00112233445566778899AABBCCDDEEFF"
            ct_hex = aes.encrypt_block(bytes.fromhex(block_hex), words).hex().upper()
            expected = "8EA2B7CA516745BFEAFC49904B496089"
            st.code(
                f"Key (32B):  {bytes(range(32)).hex().upper()}\n"
                f"Block:      {block_hex}\n"
                f"Output:     {ct_hex}\n"
                f"Expected:   {expected}\n"
                f"Match:      {ct_hex == expected}"
            )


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
    st.code(f"Base32 Alphabet: {otp.B32}")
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
