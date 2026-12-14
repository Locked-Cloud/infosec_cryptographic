import base64
import re
import time
import streamlit as st
from data import aes, classical, csprng, des, hashing, otp, rsa

st.title("Info_Sec")

tabs = st.tabs([
    "Classical",
    "DES",
    "AES-GCM",
    "RSA",
    "Hybrid",
    "Hash & HMAC",
    "OTP",
    "CSPRNG",
])

# 1. Classical Ciphers (Manual: Caesar, Monoalphabetic, Playfair, Transposition)
with tabs[0]:
    cipher = st.selectbox("Cipher", ["caesar", "mono", "playfair", "transp"])
    action = st.radio("Action", ["encrypt", "decrypt"], horizontal=True)
    text = st.text_area("Text", "Attack at dawn!", key="cl_text")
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
                k = int(key)
                out = classical.caesar_encrypt(text, k) if action == "encrypt" else classical.caesar_decrypt(text, k)
                back = classical.caesar_decrypt(out, k) if action == "encrypt" else classical.caesar_encrypt(out, k)
                st.code(f"Result:    {out}\nRoundtrip: {back}")
            elif cipher == "mono":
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

# 2. DES (Educational Only — arbitrary-length text or 16-hex block)
with tabs[1]:
    action = st.radio("Action", ["encrypt", "decrypt"], horizontal=True, key="des_act")
    text = st.text_input("Plaintext (any text or 16 hex) / Ciphertext (hex)", "Educational DES Test", key="des_text")
    key = st.text_input("Key (16 hex)", des.DES_TEST["key"], key="des_key")
    if st.button("Run DES", key="des_btn"):
        try:
            s = text.strip()
            if not re.fullmatch(r"[0-9a-fA-F]{16}", key.strip()):
                raise ValueError("Key must be 16 hex digits.")
            if re.fullmatch(r"[0-9a-fA-F]{16}", s):
                if action == "encrypt":
                    ct = des.des_encrypt_block_hex(s, key)["ciphertext"]
                    pt = des.des_decrypt_block_hex(ct, key)["plaintext"]
                    st.code(f"Plaintext (hex):  {s.upper()}\nCiphertext (hex): {ct}\nRecovered (hex):  {pt}")
                else:
                    pt = des.des_decrypt_block_hex(s, key)["plaintext"]
                    st.code(f"Ciphertext (hex): {s.upper()}\nPlaintext (hex):  {pt}")
            else:
                if action == "encrypt":
                    ct = des.des_encrypt_text(text, key)
                    pt = des.des_decrypt_text(ct, key)
                    st.code(f"Plaintext:        {text}\nCiphertext (hex): {ct}\nRecovered:        {pt}")
                else:
                    pt = des.des_decrypt_text(s, key)
                    st.code(f"Ciphertext (hex): {s.upper()}\nPlaintext:        {pt}")
        except Exception as e:
            st.error(str(e))

# 3. AES-256 & AES-GCM (Manual Pure-Python AES-256)
with tabs[2]:
    aes_act = st.radio("Action", ["encrypt", "decrypt", "block"], horizontal=True, key="aes_act")

    if "aes_key" not in st.session_state:
        fresh_key = aes.random_bytes(32).hex().upper()
        st.session_state["aes_key"] = fresh_key
        st.session_state["aes_key_in"] = fresh_key
        st.session_state["aes_dec_key"] = fresh_key
        st.session_state["aes_blk_key"] = fresh_key

    if aes_act == "encrypt":
        if st.button("New Random Key", key="aes_new_key"):
            fresh_key = aes.random_bytes(32).hex().upper()
            st.session_state["aes_key"] = fresh_key
            st.session_state["aes_key_in"] = fresh_key
            st.session_state["aes_dec_key"] = fresh_key
            st.session_state["aes_blk_key"] = fresh_key
        key_hex = st.text_input("AES-256 Key (64 hex / 32 bytes)", key="aes_key_in")
        msg = st.text_area("Plaintext", "Authenticated AES-GCM test", key="aes_msg")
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
                    f"Key (256-bit):   {k.hex().upper()}\n"
                    f"Nonce (12B hex): {nonce.hex().upper()}\n"
                    f"Ciphertext:      {ct.hex().upper()}\n"
                    f"Auth Tag (16B):  {tag.hex().upper()}\n"
                    f"Ciphertext+Tag:  {out.hex().upper()}\n"
                    f"Recovered:       {ok_text}\n"
                    f"Wrong key test:  {wrong_msg}\n"
                    f"Tamper test:     {tamper_msg}"
                )
            except Exception as e:
                st.error(str(e))
    elif aes_act == "decrypt":
        key_hex = st.text_input("AES-256 Key (64 hex / 32 bytes)", key="aes_dec_key")
        nonce_hex = st.text_input("Nonce (24 hex / 12 bytes)", "", key="aes_dec_nonce")
        ct_hex = st.text_area("Ciphertext+Tag (hex)", "", key="aes_dec_ct")
        if st.button("Run AES-GCM Decrypt", key="aes_dec_btn"):
            try:
                k = bytes.fromhex(key_hex.strip())
                nonce = bytes.fromhex(nonce_hex.strip())
                data_in = bytes.fromhex(ct_hex.strip())
                plain = aes.gcm_decrypt(k, nonce, data_in).decode("utf-8")
                st.code(f"Recovered Plaintext: {plain}")
            except Exception as e:
                st.error(str(e))
    else:
        key_hex = st.text_input("AES-256 Key (64 hex / 32 bytes)", key="aes_blk_key")
        blk_hex = st.text_input("Block (32 hex / 16 bytes)", "00112233445566778899AABBCCDDEEFF", key="aes_blk_in")
        if st.button("Run AES-256 Block Encrypt", key="aes_blk_btn"):
            try:
                k = bytes.fromhex(key_hex.strip())
                blk = bytes.fromhex(blk_hex.strip())
                words = aes.key_expansion(k)
                ct_blk = aes.encrypt_block(blk, words)
                st.code(
                    f"Key (256-bit):   {k.hex().upper()}\n"
                    f"Plaintext (16B): {blk.hex().upper()}\n"
                    f"Ciphertext (16B):{ct_blk.hex().upper()}"
                )
            except Exception as e:
                st.error(str(e))


def _rsa_keys():
    if "kp" not in st.session_state:
        st.session_state["kp"] = rsa.generate_keypair()
        st.session_state["wrong_kp"] = rsa.generate_keypair()
    return st.session_state["kp"], st.session_state["wrong_kp"]


# 4. RSA-OAEP (Established Library)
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
                f"Recovered:        {ok_text}\n"
                f"Wrong key test:   {wrong_msg}\n"
                f"200-byte test:    {size_msg}"
            )
        except Exception as e:
            st.error(str(e))

# 5. Hybrid Encryption (AES-GCM + RSA-OAEP)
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
                f"Recovered:             {ok_text}\n"
                f"Wrong private key:     {wrong_msg}"
            )
        except Exception as e:
            st.error(str(e))

# 6. SHA-256 & HMAC
with tabs[5]:
    msg_a = st.text_input("Input A", "Security of Information Systems", key="hash_a")
    msg_b = st.text_input("Input B (compare SHA-256)", "security of Information Systems", key="hash_b")
    key = st.text_input("HMAC Secret Key", "demo-secret-key", key="hash_key")
    if st.button("Run Hash & HMAC", key="hash_btn"):
        try:
            if not msg_a or not msg_b or not key:
                raise ValueError("Inputs A, B, and HMAC key are required.")
            d1 = hashing.sha256_hex(msg_a)
            d2 = hashing.sha256_hex(msg_b)
            diff = hashing.hex_bit_diff(d1, d2)

            tag = hashing.hmac_sha256_hex(key, msg_a)
            v_ok = hashing.hmac_verify_hex(key, msg_a, tag)
            v_msg = hashing.hmac_verify_hex(key, msg_a + "!", tag)
            v_key = hashing.hmac_verify_hex(key + "x", msg_a, tag)

            st.code(
                f"SHA-256(A):       {d1}\n"
                f"SHA-256(B):       {d2}\n"
                f"Avalanche diff:   {diff} / 256 bits\n"
                f"HMAC-SHA-256:     {tag}\n"
                f"Verify valid:     {v_ok}\n"
                f"Verify tampered:  {v_msg}\n"
                f"Verify wrong key: {v_key}"
            )
        except Exception as e:
            st.error(str(e))

# 7. OTP (Interactive HOTP & TOTP Verification)
with tabs[6]:
    st.code(f"Base32 Alphabet: {otp.B32}")
    st.session_state.setdefault("otp_secret", otp.generate_secret())
    if st.button("New Test Secret", key="otp_new_sec"):
        st.session_state["otp_secret"] = otp.generate_secret()
    secret = st.text_input("Shared Base32 Secret (Test)", value=st.session_state["otp_secret"], key="otp_sec_in")

    otp_mode = st.radio("OTP Type", ["TOTP (Time-based)", "HOTP (Counter-based)"], horizontal=True, key="otp_mode")
    try:
        if otp_mode.startswith("TOTP"):
            now = int(time.time())
            live_code = otp.totp(secret, now)
            st.code(f"Current Valid TOTP: {live_code}  ({otp.TOTP_STEP - (now % otp.TOTP_STEP)}s left)")
            entered = st.text_input("Enter 6-Digit TOTP Code", live_code, key="totp_in")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify Code", key="totp_ok"):
                res = otp.verify_totp(secret, entered, now)
                st.success(f"VALID ({entered})") if res["valid"] else st.error(f"INVALID ({res['reason']})")
            if c2.button("Test Invalid Code", key="totp_bad"):
                bad = "000001" if live_code == "000000" else "000000"
                res = otp.verify_totp(secret, bad, now)
                st.error(f"Rejected invalid code {bad}: {res['reason']}")
            if c3.button("Test Expired Code", key="totp_exp"):
                old = otp.totp(secret, now - 5 * otp.TOTP_STEP)
                res = otp.verify_totp(secret, old, now)
                st.error(f"Rejected expired code {old}: {res['reason']}")
        else:
            counter = st.number_input("Counter", min_value=0, value=0, step=1, key="hotp_cnt")
            live_hotp = otp.hotp(secret, counter)
            st.code(f"Current Valid HOTP (counter={int(counter)}): {live_hotp}")
            entered = st.text_input("Enter 6-Digit HOTP Code", live_hotp, key="hotp_in")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify Code", key="hotp_ok"):
                res = otp.verify_hotp(secret, entered, counter)
                st.success(f"VALID ({entered})") if res["valid"] else st.error(f"INVALID ({res['reason']})")
            if c2.button("Test Invalid Code", key="hotp_bad"):
                bad = "000001" if live_hotp == "000000" else "000000"
                res = otp.verify_hotp(secret, bad, counter)
                st.error(f"Rejected invalid code {bad}: {res['reason']}")
            if c3.button("Test Wrong Counter", key="hotp_sync"):
                res = otp.verify_hotp(secret, live_hotp, counter + 5)
                st.error(f"Rejected out-of-sync code at counter {int(counter) + 5}: {res['reason']}")
    except Exception as e:
        st.error(str(e))

# 8. Cryptographically Secure Random Number Generator (CSPRNG)
with tabs[7]:
    c1, c2 = st.columns(2)
    n_bytes = c1.number_input("Random Bytes", min_value=1, max_value=256, value=32, step=1, key="csprng_bytes")
    pw_len = c2.number_input("Password Length", min_value=8, max_value=64, value=16, step=1, key="csprng_pw_len")
    c3, c4 = st.columns(2)
    r_min = c3.number_input("Integer Min", value=1, step=1, key="csprng_min")
    r_max = c4.number_input("Integer Max", value=1000000, step=1, key="csprng_max")

    if st.button("Generate CSPRNG", key="csprng_btn"):
        try:
            b1 = csprng.random_bytes(int(n_bytes))
            b2 = csprng.random_bytes(int(n_bytes))
            stats = csprng.bit_balance(b1)
            tok = csprng.random_urlsafe(int(n_bytes))
            val = csprng.random_int(int(r_min), int(r_max))
            pw = csprng.random_password(int(pw_len))
            st.code(
                f"Bytes 1 ({int(n_bytes)}B hex): {b1.hex().upper()}\n"
                f"Bytes 2 ({int(n_bytes)}B hex): {b2.hex().upper()}\n"
                f"Independent samples: {'distinct' if b1 != b2 else 'equal'}\n"
                f"Bit balance (Sample 1): 0s={stats['zeros']}, 1s={stats['ones']} ({stats['one_ratio']:.2%} ones)\n"
                f"URL-safe token:  {tok}\n"
                f"Random integer:  {val} (in [{int(r_min)}, {int(r_max)}])\n"
                f"Random password: {pw}"
            )
        except Exception as e:
            st.error(str(e))