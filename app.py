import base64
import re
import time
import streamlit as st
from data import aes, classical, csprng, des, hashing, hybrid, otp, rsa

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
    cipher = st.selectbox("Cipher", ["caesar", "mono", "playfair", "transp"], key="cl_cipher")
    if st.session_state.get("cl_cipher_prev") != cipher:
        defaults = {
            "caesar": "3",
            "mono": classical.generate_mono_key(),
            "playfair": "MONARCHY",
            "transp": "ZEBRAS",
        }
        st.session_state["cl_key"] = defaults[cipher]
        st.session_state["cl_cipher_prev"] = cipher

    action = st.radio("Action", ["encrypt", "decrypt"], horizontal=True)
    text = st.text_area("Text", "Attack at dawn!", key="cl_text")
    if cipher == "mono" and st.button("New Random Key", key="mono_new_key"):
        st.session_state["cl_key"] = classical.generate_mono_key()
    key = st.text_input("Shift (k)" if cipher == "caesar" else "Key", key="cl_key")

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

def _format_des_rounds(rounds):
    lines = ["Round | L        | R        | Subkey", "-" * 42]
    for r in rounds:
        lines.append(f"  {r['round']:02d}  | {r['L']} | {r['R']} | {r['subkey']}")
    return "\n".join(lines)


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
                    enc_res = des.des_encrypt_block_hex(s, key, collect_trace=True)
                    dec_res = des.des_decrypt_block_hex(enc_res["ciphertext"], key, collect_trace=True)
                    st.code(f"Plaintext (hex):  {s.upper()}\nCiphertext (hex): {enc_res['ciphertext']}\nRecovered (hex):  {dec_res['plaintext']}")
                    with st.expander("DES Encryption Rounds (16 Rounds)", expanded=True):
                        st.code(_format_des_rounds(enc_res["rounds"]))
                    with st.expander("DES Decryption Rounds (16 Rounds)", expanded=True):
                        st.code(_format_des_rounds(dec_res["rounds"]))
                else:
                    dec_res = des.des_decrypt_block_hex(s, key, collect_trace=True)
                    st.code(f"Ciphertext (hex): {s.upper()}\nPlaintext (hex):  {dec_res['plaintext']}")
                    with st.expander("DES Decryption Rounds (16 Rounds)", expanded=True):
                        st.code(_format_des_rounds(dec_res["rounds"]))
            else:
                if action == "encrypt":
                    ct = des.des_encrypt_text(text, key)
                    pt = des.des_decrypt_text(ct, key)
                    raw = text.encode("utf-8")
                    pad_len = 8 - (len(raw) % 8)
                    first_blk = (raw + bytes([pad_len] * pad_len))[:8].hex().upper()
                    enc_res = des.des_encrypt_block_hex(first_blk, key, collect_trace=True)
                    dec_res = des.des_decrypt_block_hex(enc_res["ciphertext"], key, collect_trace=True)
                    st.code(f"Plaintext:        {text}\nCiphertext (hex): {ct}\nRecovered:        {pt}")
                    with st.expander("DES Block 1 Encryption Rounds (16 Rounds)", expanded=True):
                        st.code(_format_des_rounds(enc_res["rounds"]))
                    with st.expander("DES Block 1 Decryption Rounds (16 Rounds)", expanded=True):
                        st.code(_format_des_rounds(dec_res["rounds"]))
                else:
                    pt = des.des_decrypt_text(s, key)
                    first_ct_blk = re.sub(r"\s+", "", s)[:16]
                    dec_res = des.des_decrypt_block_hex(first_ct_blk, key, collect_trace=True)
                    st.code(f"Ciphertext (hex): {s.upper()}\nPlaintext:        {pt}")
                    with st.expander("DES Block 1 Decryption Rounds (16 Rounds)", expanded=True):
                        st.code(_format_des_rounds(dec_res["rounds"]))
        except Exception as e:
            st.error(str(e))

def _rsa_keys():
    if "kp" not in st.session_state:
        st.session_state["kp"] = rsa.generate_keypair()
        st.session_state["wrong_kp"] = rsa.generate_keypair()
    return st.session_state["kp"], st.session_state["wrong_kp"]


def _render_hybrid(prefix: str):
    """Render Hybrid Encryption (AES-256-GCM + RSA-OAEP) inside AES or RSA tabs."""
    hyb_act = st.radio("Hybrid Action", ["encrypt", "decrypt"], horizontal=True, key=f"{prefix}_hyb_act")
    if hyb_act == "encrypt":
        msg = st.text_area("Data (any length)", "Hybrid encryption test payload " * 3, key=f"{prefix}_hyb_msg")
        if st.button("Run Hybrid Encrypt", key=f"{prefix}_hyb_btn"):
            try:
                kp, wrong_kp = _rsa_keys()
                enc = hybrid.hybrid_encrypt(kp, msg.encode("utf-8"))
                aes_key = enc["aes_key"]
                nonce = enc["nonce"]
                ct = enc["ciphertext"]
                wrapped = enc["wrapped_key"]

                dec = hybrid.hybrid_decrypt(kp, wrapped, nonce, ct)
                unwrapped = dec["aes_key"]
                ok_text = dec["plaintext"].decode("utf-8")

                try:
                    hybrid.hybrid_decrypt(wrong_kp, wrapped, nonce, ct)
                    wrong_msg = "unexpected success"
                except rsa.RsaError as e:
                    wrong_msg = f"rejected ({e})"

                bad_ct = bytes([ct[0] ^ 1]) + ct[1:]
                try:
                    hybrid.hybrid_decrypt(kp, wrapped, nonce, bad_ct)
                    tamper_msg = "unexpected success"
                except ValueError as e:
                    tamper_msg = f"rejected ({e})"

                wrapped_b64 = base64.b64encode(wrapped).decode()
                nonce_hex = nonce.hex().upper()
                ct_hex = ct.hex().upper()
                st.session_state[f"{prefix}_hyb_dec_wrapped"] = wrapped_b64
                st.session_state[f"{prefix}_hyb_dec_nonce"] = nonce_hex
                st.session_state[f"{prefix}_hyb_dec_ct"] = ct_hex

                st.code(
                    f"1. AES Key (256-bit hex):         {aes_key.hex().upper()}\n"
                    f"2. AES-Encrypted Message (hex):   {ct_hex}\n"
                    f"   Nonce (12B hex):               {nonce_hex}\n"
                    f"3. RSA-Encrypted AES Key (B64):   {wrapped_b64}\n"
                    f"4. RSA-Decrypted AES Key (hex):   {unwrapped.hex().upper()}\n"
                    f"5. AES-Decrypted Message:         {ok_text}\n"
                    f"Wrong RSA private key:            {wrong_msg}\n"
                    f"Tamper test (AES-GCM):            {tamper_msg}"
                )
            except Exception as e:
                st.error(str(e))
    else:
        wrapped_b64 = st.text_area("RSA-Encrypted AES Key (B64)", key=f"{prefix}_hyb_dec_wrapped")
        nonce_hex = st.text_input("Nonce (24 hex / 12 bytes)", key=f"{prefix}_hyb_dec_nonce")
        ct_hex = st.text_area("AES-Encrypted Message (Ciphertext+Tag hex)", key=f"{prefix}_hyb_dec_ct")
        if st.button("Run Hybrid Decrypt", key=f"{prefix}_hyb_dec_btn"):
            try:
                kp, _ = _rsa_keys()
                wrapped = base64.b64decode(wrapped_b64.strip())
                nonce = bytes.fromhex(nonce_hex.strip())
                ct = bytes.fromhex(ct_hex.strip())
                dec = hybrid.hybrid_decrypt(kp, wrapped, nonce, ct)
                aes_key = dec["aes_key"]
                plain = dec["plaintext"].decode("utf-8")
                st.code(
                    f"RSA-Decrypted AES Key (hex): {aes_key.hex().upper()}\n"
                    f"AES-Decrypted Message:       {plain}"
                )
            except Exception as e:
                st.error(str(e))


# 3. AES-256-GCM (Manual Pure-Python AES-256)
with tabs[2]:
    aes_act = st.radio("Action", ["encrypt", "decrypt"], horizontal=True, key="aes_act")

    if "aes_key" not in st.session_state:
        fresh_key = aes.random_bytes(32).hex().upper()
        st.session_state["aes_key"] = fresh_key
        st.session_state["aes_key_in"] = fresh_key
        st.session_state["aes_dec_key"] = fresh_key

    if aes_act == "encrypt":
        if st.button("New Random Key", key="aes_new_key"):
            fresh_key = aes.random_bytes(32).hex().upper()
            st.session_state["aes_key"] = fresh_key
            st.session_state["aes_key_in"] = fresh_key
            st.session_state["aes_dec_key"] = fresh_key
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
    else:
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


# 4. RSA-OAEP (Established Library)
with tabs[3]:
    if st.button("Generate New RSA Keypair", key="rsa_new_keys"):
        new_kp = rsa.generate_keypair()
        st.session_state["kp"] = new_kp
        st.session_state["wrong_kp"] = rsa.generate_keypair()
        st.session_state["rsa_pub_pem"] = rsa.export_public_pem(new_kp)
        st.session_state["rsa_priv_pem"] = rsa.export_private_pem(new_kp)
        st.session_state["rsa_dec_priv_pem"] = st.session_state["rsa_priv_pem"]
    kp, wrong_kp = _rsa_keys()
    st.session_state.setdefault("rsa_pub_pem", rsa.export_public_pem(kp))
    st.session_state.setdefault("rsa_priv_pem", rsa.export_private_pem(kp))
    with st.expander("Generated RSA-2048 Public & Private Keys (PEM)", expanded=True):
        c1, c2 = st.columns(2)
        c1.text_area("Public Key (PEM)", height=180, key="rsa_pub_pem")
        c2.text_area("Private Key (PEM)", height=180, key="rsa_priv_pem")

    rsa_act = st.radio("Action", ["encrypt", "decrypt"], horizontal=True, key="rsa_act")
    if rsa_act == "encrypt":
        msg = st.text_area("Message (max 190 bytes)", "Short RSA secret", key="rsa_msg")
        if st.button("Run RSA Encrypt", key="rsa_btn"):
            try:
                pub_kp = rsa.load_public_pem(st.session_state["rsa_pub_pem"])
                priv_kp = rsa.load_private_pem(st.session_state["rsa_priv_pem"])
                ct = rsa.oaep_encrypt(pub_kp, msg.encode("utf-8"))
                ct_b64 = base64.b64encode(ct).decode()
                st.session_state["rsa_dec_ct"] = ct_b64
                ok_text = rsa.oaep_decrypt(priv_kp, ct).decode("utf-8")

                try:
                    rsa.oaep_decrypt(wrong_kp, ct)
                    wrong_msg = "unexpected success"
                except rsa.RsaError as e:
                    wrong_msg = f"rejected ({e})"

                try:
                    rsa.oaep_encrypt(pub_kp, bytes(200))
                    size_msg = "unexpected success"
                except rsa.RsaError as e:
                    size_msg = f"rejected ({e})"

                st.code(
                    f"Ciphertext (B64): {ct_b64}\n"
                    f"Recovered:        {ok_text}\n"
                    f"Wrong key test:   {wrong_msg}\n"
                    f"200-byte test:    {size_msg}"
                )
            except Exception as e:
                st.error(str(e))
    else:
        st.session_state.setdefault("rsa_dec_priv_pem", st.session_state["rsa_priv_pem"])
        dec_priv_pem = st.text_area("Private Key (PEM)", height=150, key="rsa_dec_priv_pem")
        ct_b64 = st.text_area("Ciphertext (Base64)", key="rsa_dec_ct")
        if st.button("Run RSA Decrypt", key="rsa_dec_btn"):
            try:
                priv_kp = rsa.load_private_pem(dec_priv_pem)
                ct = base64.b64decode(ct_b64.strip())
                plain = rsa.oaep_decrypt(priv_kp, ct).decode("utf-8")
                st.code(f"Recovered Plaintext: {plain}")
            except Exception as e:
                st.error(str(e))

# 5. Hybrid Encryption (AES-256-GCM + RSA-OAEP)
with tabs[4]:
    _render_hybrid("hyb")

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
    st.session_state.setdefault("otp_sec_in", otp.base32_encode(otp.generate_secret()))
    if st.button("New Test Secret", key="otp_new_sec"):
        st.session_state["otp_sec_in"] = otp.base32_encode(otp.generate_secret())
    secret_b32 = st.text_input("Shared Base32 Secret (Test)", key="otp_sec_in")

    otp_mode = st.radio("OTP Type", ["TOTP (Time-based)", "HOTP (Counter-based)"], horizontal=True, key="otp_mode")
    try:
        secret_bytes = otp.base32_decode(secret_b32)
        if otp_mode.startswith("TOTP"):
            now = int(time.time())
            step = now // otp.TOTP_STEP
            live_code = otp.totp(secret_bytes, now)
            if st.session_state.get("totp_sync") != (secret_b32, step):
                st.session_state["totp_in"] = live_code
                st.session_state["totp_sync"] = (secret_b32, step)
            st.code(f"Current Valid TOTP: {live_code}  ({otp.TOTP_STEP - (now % otp.TOTP_STEP)}s left)")
            entered = st.text_input("Enter 6-Digit TOTP Code", key="totp_in")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify Code", key="totp_ok"):
                res = otp.verify_totp(secret_bytes, entered, now)
                if res["valid"]:
                    st.success(f"VALID ({entered})")
                else:
                    st.error(f"INVALID ({res['reason']})")
            if c2.button("Test Invalid Code", key="totp_bad"):
                bad = "000001" if live_code == "000000" else "000000"
                res = otp.verify_totp(secret_bytes, bad, now)
                st.error(f"Rejected invalid code {bad}: {res['reason']}")
            if c3.button("Test Expired Code", key="totp_exp"):
                old = otp.totp(secret_bytes, now - 5 * otp.TOTP_STEP)
                res = otp.verify_totp(secret_bytes, old, now)
                st.error(f"Rejected expired code {old}: {res['reason']}")
        else:
            counter = st.number_input("Counter", min_value=0, value=0, step=1, key="hotp_cnt")
            live_hotp = otp.hotp(secret_bytes, counter)
            if st.session_state.get("hotp_sync_key") != (secret_b32, int(counter)):
                st.session_state["hotp_in"] = live_hotp
                st.session_state["hotp_sync_key"] = (secret_b32, int(counter))
            st.code(f"Current Valid HOTP (counter={int(counter)}): {live_hotp}")
            entered = st.text_input("Enter 6-Digit HOTP Code", key="hotp_in")
            c1, c2, c3 = st.columns(3)
            if c1.button("Verify Code", key="hotp_ok"):
                ok = entered.strip() == live_hotp
                if ok:
                    st.success(f"VALID ({entered})")
                else:
                    st.error("INVALID (no-match)")
            if c2.button("Test Invalid Code", key="hotp_bad"):
                bad = "000001" if live_hotp == "000000" else "000000"
                st.error(f"Rejected invalid code {bad}: no-match")
            if c3.button("Test Wrong Counter", key="hotp_sync"):
                other = otp.hotp(secret_bytes, int(counter) + 5)
                if live_hotp != other:
                    st.error(f"Rejected out-of-sync code at counter {int(counter) + 5}: no-match")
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