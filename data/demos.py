# Demo handlers - each one builds the list of printed lines (step by step)
# that the UI shows. The crypto work happens in the sibling modules; this file
# only formats every step into a line.

import math
import re
import secrets
import time

from . import aes, classical, des, hashing, otp, rsa


class DemoError(ValueError):
    """A friendly, user-facing error - printed as an ERROR line, never crashes the app."""


class Printer:
    def __init__(self):
        self.lines = []

    def p(self, text, tone=""):
        self.lines.append({"text": text, "tone": tone, "indent": False})

    def note(self, text, tone=""):
        self.lines.append({"text": text, "tone": tone, "indent": True})


def _need_text(v, label):
    t = str(v or "").strip()
    if not t:
        raise DemoError(f"{label} is required.")
    return t


def _need_hex(v, digits, label):
    c = re.sub(r"\s+", "", re.sub(r"^0x", "", str(v or ""), flags=re.IGNORECASE))
    if not re.fullmatch(rf"[0-9a-fA-F]{{{digits}}}", c):
        raise DemoError(f"{label} must be exactly {digits} hex digits (0-9, A-F).")
    return c.upper()


def _flip_first_char(s):
    c = s[0]
    if "a" <= c <= "z":
        return c.upper() + s[1:]
    if "A" <= c <= "Z":
        return c.lower() + s[1:]
    return ("X" if c == "x" else "x") + s[1:]


# ---------------- Classical ciphers ----------------

_CLASSICAL_CIPHERS = ("caesar", "caesar_t1", "caesar_t2", "mono", "vigenere", "playfair", "transp")
_ATTACK_CIPHERS = ("caesar", "mono")


def _twist_shift(length, i, twist):
    # the shift formulas of the two twists (standard Caesar uses one fixed shift)
    if twist == 1:
        return length + i
    return length + (1 if i % 2 == 0 else -1)


def _classical_demo(req):
    pr = Printer()
    p, note = pr.p, pr.note
    cipher = str(req.get("cipher") or "")
    if cipher not in _CLASSICAL_CIPHERS:
        raise DemoError("Unknown classical cipher - pick one of: " + ", ".join(_CLASSICAL_CIPHERS) + ".")
    direction = req.get("action")
    if direction not in ("encrypt", "decrypt", "attack"):
        raise DemoError("Action must be encrypt, decrypt or attack.")
    if direction == "attack" and cipher not in _ATTACK_CIPHERS:
        raise DemoError(f"This cipher has no attack demo - attacks exist for: {', '.join(_ATTACK_CIPHERS)}.")
    word_in = "plaintext" if direction == "encrypt" else "ciphertext"
    word_out = "ciphertext" if direction == "encrypt" else "plaintext"

    if cipher == "caesar":
        t = _need_text(req.get("text"), "Text")
        if direction == "attack":
            # brute force: a Caesar key has only 26 possibilities, so try them all
            p(f'Input (ciphertext): "{t}"')
            p("A Caesar key has only 26 possibilities - try every shift:")
            for s in range(26):
                note(f"shift {s:2d}: {classical.caesar_decrypt(t, s)}")
            p("The correct shift is the line that reads like English.", "ok")
            return pr
        try:
            k = float(str(req.get("key") or "").strip())
        except ValueError:
            raise DemoError("Shift must be a number between 0 and 25.")
        if not math.isfinite(k):
            raise DemoError("Shift must be a number between 0 and 25.")
        kk = ((math.trunc(k) % 26) + 26) % 26
        p(f'Input ({word_in}): "{t}"')
        p(f"Shift: {kk}")
        mapping = " ".join(f"{chr(65 + c)}->{chr((c + kk) % 26 + 65)}" for c in range(26))
        p(f"Substitution: {mapping}")
        out = classical.caesar_encrypt(t, kk) if direction == "encrypt" else classical.caesar_decrypt(t, kk)
        p(f"Result ({word_out}): {out}", "ok")
        back = classical.caesar_decrypt(out, kk) if direction == "encrypt" else classical.caesar_encrypt(out, kk)
        if back == t:
            p("Roundtrip: matches the input - OK", "ok")
        else:
            p(f"Roundtrip: MISMATCH ({back})", "err")
        return pr

    if cipher in ("caesar_t1", "caesar_t2"):
        t = _need_text(req.get("text"), "Text")
        twist = 1 if cipher == "caesar_t1" else 2
        p(f'Input ({word_in}): "{t}"')
        if twist == 1:
            p("Twist 1: the shift of position i is len(text) + i - it grows with every letter.")
        else:
            p("Twist 2: the shift is len(text), +1 on even positions and -1 on odd positions.")
        p(f"Text length: {len(t)} (the length is part of the key)")
        enc = classical.caesar_twist1_encrypt if twist == 1 else classical.caesar_twist2_encrypt
        dec = classical.caesar_twist1_decrypt if twist == 1 else classical.caesar_twist2_decrypt
        sign = "+" if direction == "encrypt" else "-"
        pieces = []
        for i, ch in enumerate(t):
            sh = _twist_shift(len(t), i, twist)
            moved = classical.shift_one_char(ch, sh if direction == "encrypt" else -sh)
            pieces.append(f"{ch} {sign}{sh} -> {moved}")
        for i in range(0, len(pieces), 4):
            note("   ".join(pieces[i:i + 4]))
        out = enc(t) if direction == "encrypt" else dec(t)
        p(f"Result ({word_out}): {out}", "ok")
        back = dec(out) if direction == "encrypt" else enc(out)
        if back == t:
            p("Roundtrip: matches the input - OK", "ok")
        else:
            p(f"Roundtrip: MISMATCH ({back})", "err")
        return pr

    if cipher == "mono":
        t = _need_text(req.get("text"), "Text")
        key_raw = str(req.get("key") or "").strip()

        if direction == "attack":
            # frequency analysis: rank the cipher letters by how often they
            # appear and guess them against the English frequency order
            res = classical.frequency_analysis(t)
            p(f'Input (ciphertext): "{t}"')
            if not res["counts"]:
                raise DemoError("Ciphertext must contain letters A-Z to analyse.")
            if sum(res["counts"].values()) < 100:
                p("Short text - frequency analysis needs statistics, it works best on long texts (a page or more).")
            counts_line = ", ".join(f"{c}: {n}" for c, n in res["counts"].most_common())
            p(f"Letter counts (most common first): {counts_line}")
            p(f"Cipher letters by frequency: {''.join(res['ranked'])}")
            p(f"English frequency order to compare: {classical.ENGLISH_FREQ_ORDER}")
            mapping = " ".join(f"{c}->{res['guess'][c]}" for c in res["ranked"])
            p(f"Guessed key (cipher -> plain): {mapping}")
            p(f'Decrypted with the guessed key: "{res["guessed_text"]}"', "ok")
            p("The naive guess maps every frequency rank onto E, T, A, O... - real cryptanalysis refines it with digrams and common words.", "ok")
            return pr

        if not key_raw:
            if direction == "decrypt":
                raise DemoError("Decrypt needs the 26-letter key - copy it from the Encrypt output.")
            key_raw = classical.generate_mono_key()
            p(f'Input (plaintext): "{t}"')
            p(f"Key: {key_raw} (random shuffle of A-Z - copy this exact key to decrypt)")
        else:
            try:
                key_raw = classical.validate_mono_key(key_raw)
            except ValueError as e:
                raise DemoError(str(e))
            p(f'Input ({word_in}): "{t}"')
            p(f"Key: {key_raw} (validated: 26 letters, every letter exactly once)")
        p(f"Plain alphabet: {classical.ALPHABET}")
        p(f"Key alphabet:   {key_raw}")
        out = classical.mono_encrypt(t, key_raw) if direction == "encrypt" else classical.mono_decrypt(t, key_raw)
        p(f"Result ({word_out}): {out}", "ok")
        back = classical.mono_decrypt(out, key_raw) if direction == "encrypt" else classical.mono_encrypt(out, key_raw)
        if back == t:
            p("Roundtrip: matches the input - OK", "ok")
        else:
            p(f"Roundtrip: MISMATCH ({back})", "err")
        return pr

    if cipher == "vigenere":
        t = _need_text(req.get("text"), "Text")
        kw = _need_text(req.get("key"), "Key word")
        P = classical.normalize_letters(t)
        K = classical.normalize_letters(kw)
        if not P:
            raise DemoError("Text must contain letters A-Z.")
        if not K:
            raise DemoError("Key word must contain letters A-Z.")
        p(f'Input ({word_in}): "{t}"')
        p(f"Key word: {K}")
        p(f"Normalized (letters only, upper case): {P}")
        p(f"Key repeated over the text: {K * (len(P) // len(K)) + K[:len(P) % len(K)]}")
        p("Every letter (numbers: A=0 ... Z=25):")
        pieces = []
        for i, ch in enumerate(P):
            k = K[i % len(K)]
            num = classical.char_to_num(ch)
            knum = classical.char_to_num(k)
            if direction == "encrypt":
                out_num = (num + knum) % 26
                pieces.append(f"{ch}({num}) + {k}({knum}) -> {classical.num_to_char(out_num)}({out_num})")
            else:
                out_num = (num - knum + 26) % 26
                pieces.append(f"{ch}({num}) - {k}({knum}) -> {classical.num_to_char(out_num)}({out_num})")
        for i in range(0, len(pieces), 3):
            note("   ".join(pieces[i:i + 3]))
        out = classical.vigenere_encrypt(t, kw) if direction == "encrypt" else classical.vigenere_decrypt(t, kw)
        p(f"Result ({word_out}): {out}", "ok")
        back = classical.vigenere_decrypt(out, kw) if direction == "encrypt" else classical.vigenere_encrypt(out, kw)
        if back == P:
            p("Roundtrip: matches the normalized input - OK", "ok")
        else:
            p(f"Roundtrip: MISMATCH ({back})", "err")
        return pr

    if cipher == "playfair":
        t = _need_text(req.get("text"), "Text")
        kw = _need_text(req.get("key"), "Keyword")
        norm = classical.playfair_normalize(t)
        if not norm:
            raise DemoError("Text must contain at least one letter A-Z (J is read as I).")
        square = classical.playfair_square(kw)
        p(f'Input ({word_in}): "{t}"')
        if direction == "encrypt":
            p(f"Normalized (letters only, J replaced by I): {norm}")
        if direction == "decrypt" and len(norm) % 2 != 0:
            raise DemoError("Playfair ciphertext must have an even number of letters.")
        p(f'Key square from "{classical.playfair_normalize(kw)}" (I and J share one cell):')
        for row in square:
            note(" ".join(row))
        pairs = (
            classical.playfair_digraphs(norm)
            if direction == "encrypt"
            else [norm[i:i + 2] for i in range(0, len(norm), 2)]
        )
        if direction == "encrypt":
            joined = " ".join(pairs)
            p(f"Digraphs (X fills double letters and the last single letter): {joined}")
        else:
            p(f"Digraphs: {' '.join(pairs)}")
        p("Each digraph:")
        for pair in pairs:
            a, b = pair[0], pair[1]
            rule = classical.pair_rule(square, a, b, direction)
            pair_out = classical.process_pair(pair, square, direction)
            note(f"{a}{b} ({rule}) -> {pair_out}")
        out = (
            classical.playfair_encrypt(norm, kw)
            if direction == "encrypt"
            else classical.playfair_decrypt(norm, kw)
        )
        p(f"Result ({word_out}): {out}", "ok")
        if direction == "encrypt":
            back = classical.playfair_decrypt(out, kw)
            if back == norm:
                p("Roundtrip: matches the normalized plaintext - OK", "ok")
            else:
                p(f"Roundtrip: output after decrypt: {back} (filler letters remain)")
        return pr

    # columnar transposition
    t = _need_text(req.get("text"), "Text")
    kw = _need_text(req.get("key"), "Key")
    order = classical.transposition_column_order(kw)
    key_norm = classical.transposition_normalize(kw)
    p(f'Input ({word_in}): "{t}"')
    p(f'Key: "{key_norm}" -> column read order: {", ".join(str(c) for c in order)} (keyword letters in alphabetical order)')
    if direction == "encrypt":
        letters = classical.transposition_normalize(t)
        if not letters:
            raise DemoError("Text must contain at least one letter A-Z.")
        res = classical.transposition_encrypt(t, kw)
        p(f"Grid ({res['rows']} rows x {len(order)} columns, X pads the last row):")
        for row in res["grid"]:
            note(" ".join(row))
        p("Read column by column in key order:")
        for i, col in enumerate(order):
            column_text = "".join(row[col] for row in res["grid"])
            note(f"read {i + 1}: column {col} (letter {key_norm[col]}) -> {column_text}")
        p(f"Ciphertext: {res['cipher']}", "ok")
        back = classical.transposition_decrypt(res["cipher"], kw)
        if back == letters:
            p("Roundtrip: matches the normalized plaintext - OK", "ok")
        else:
            p(f"Roundtrip: MISMATCH ({back})", "err")
    else:
        clean = classical.transposition_normalize(t)
        if not clean:
            raise DemoError("Ciphertext must contain letters A-Z.")
        pt = classical.transposition_decrypt(clean, kw)
        p(f"Plaintext: {pt} (trailing X padding stripped)", "ok")
    return pr


# ---------------- DES ----------------


def _resolve_des_block(v, label):
    s = str(v or "").strip()
    if not s:
        raise DemoError(f"{label} is required (16 hex digits, or up to 8 characters of text).")
    if re.fullmatch(r"[0-9a-fA-F]{16}", s):
        return s.upper(), "16 hex digits"
    if len(s) > 8:
        raise DemoError("DES encrypts one 64-bit block: use at most 8 characters of text, or give 16 hex digits.")
    src = f'text "{s}" padded with spaces' if len(s) < 8 else f'text "{s}"'
    return des.text_to_hex_block(s), src


def _des_round_lines(r, note):
    n = r["round"] - 1
    note(f"R{n} = {r['Rprev']}  (L{n} = {r['Lprev']})")
    note(f"E(R{n}) = {r['expanded']}")
    note(f"E XOR K{r['round']} = {r['mixed']}")
    if r["round"] == 1 and r.get("sboxes"):
        boxes = r["sboxes"]
        for i in range(0, 8, 4):
            note("  ".join(f"S{b['box']}[row {b['row']}, col {b['column']}] = {b['out']}" for b in boxes[i:i + 4]))
    note(f"S-boxes -> {r['substituted']}, P -> {r['f']}")
    note(f"swap halves: L{r['round']} = {r['L']}, R{r['round']} = {r['R']}")


def _des_demo(req):
    pr = Printer()
    p, note = pr.p, pr.note
    action = req.get("action")
    if action not in ("encrypt", "decrypt"):
        raise DemoError("Action must be encrypt or decrypt.")

    if action == "encrypt":
        block, src = _resolve_des_block(req.get("text"), "Plaintext")
        k = _need_hex(req.get("key"), 16, "Key")
        p(f"Plaintext block: {block} ({src})")
        p(f"Key: {k}")
        res = des.des_encrypt_block_hex(block, k, collect_trace=True)
        kt = res["key_trace"]
        p(f"PC-1 on the key: key56 = {kt['key56']}, C0 = {kt['c0']}, D0 = {kt['d0']}")
        p("Round keys K1..K16 (PC-1, rotate, PC-2):")
        for r in res["rounds"]:
            note(f"K{r['round']} = {r['subkey']}")
        p(f"IP(plaintext) = {res['ip']}  ->  L0 = {res['ip'][:8]}, R0 = {res['ip'][8:]}")
        for r in res["rounds"]:
            p(f"Round {r['round']}: K{r['round']} = {r['subkey']}")
            _des_round_lines(r, note)
        p(f"After 16 rounds: L16 = {res['l16']}, R16 = {res['r16']}")
        p(f"Pre-output (final swap): {res['preoutput']}")
        p(f"FP(pre-output) = CIPHERTEXT: {res['ciphertext']}", "ok")
        if block == des.DES_TEST["plaintext"] and k == des.DES_TEST["key"]:
            ok = res["ciphertext"] == des.DES_TEST["expected"]
            p(
                f"Official test vector check: expected {des.DES_TEST['expected']} -> {'MATCH' if ok else 'MISMATCH'}",
                "ok" if ok else "err",
            )
        back = des.des_decrypt_block_hex(res["ciphertext"], k)
        ok = back["plaintext"] == block
        p(f"Decrypt roundtrip: {back['plaintext']} {'- OK' if ok else '- MISMATCH'}", "ok" if ok else "err")
        pr.result = {"ciphertext": res["ciphertext"]}
        return pr

    # decrypt
    block, src = _resolve_des_block(req.get("text"), "Ciphertext")
    k = _need_hex(req.get("key"), 16, "Key")
    p(f"Ciphertext block: {block} ({src})")
    p(f"Key: {k}")
    res = des.des_decrypt_block_hex(block, k, collect_trace=True)
    p("Round keys are used in REVERSE order (K16 first):")
    for r in res["rounds"]:
        note(f"round {r['round']} uses K{17 - r['round']} = {r['subkey']}")
    p(f"IP(ciphertext) = {res['ip']}  ->  L0 = {res['ip'][:8]}, R0 = {res['ip'][8:]}")
    for r in res["rounds"]:
        p(f"Round {r['round']}: subkey = {r['subkey']}")
        _des_round_lines(r, note)
    p(f"After 16 rounds: L16 = {res['l16']}, R16 = {res['r16']}")
    p(f"Pre-output (final swap): {res['preoutput']}")
    p(f"FP(pre-output) = PLAINTEXT: {res['plaintext']}", "ok")
    pr.result = {"plaintext": res["plaintext"]}
    return pr


# ---------------- AES-256-GCM ----------------


def _aes_demo(req):
    pr = Printer()
    p = pr.p
    text = _need_text(req.get("message"), "Plaintext")
    data = text.encode("utf-8")
    p(f'Plaintext ({len(data)} bytes): "{text}"')
    key = secrets.token_bytes(32)
    p(f"Generated AES-256 key (32 bytes): {key.hex().upper()}")
    nonce = secrets.token_bytes(12)
    ct_with_tag = aes.gcm_encrypt(key, nonce, data)
    ct, tag = ct_with_tag[:-16], ct_with_tag[-16:]
    p(f"Fresh 96-bit nonce (random, never reused with this key): {nonce.hex().upper()}")
    p(f"AES-256-GCM ciphertext ({len(ct)} bytes): {ct.hex().upper()}")
    p(f"Auth tag (16 bytes, GCM appends it to the ciphertext): {tag.hex().upper()}")
    back = aes.gcm_decrypt(key, nonce, ct_with_tag).decode("utf-8")
    p(f'Decrypted with the same key and nonce: "{back}"', "ok")
    wrong_key = secrets.token_bytes(32)
    try:
        aes.gcm_decrypt(wrong_key, nonce, ct_with_tag)
        p("Decrypt with a WRONG key unexpectedly succeeded", "err")
    except ValueError as e:
        p(f"Decrypt with a WRONG key: rejected by the integrity check ({e}) - no plaintext released", "ok")
    tampered = bytearray(ct_with_tag)
    tampered[0] ^= 0x01
    try:
        aes.gcm_decrypt(key, nonce, bytes(tampered))
        p("Tampered ciphertext unexpectedly decrypted", "err")
    except ValueError as e:
        p(f"Tampered ciphertext (1 bit flipped): rejected ({e}) - GCM authentication failed", "ok")
    return pr


# ---------------- RSA-OAEP ----------------


def _rsa_demo(req):
    pr = Printer()
    p = pr.p
    msg = _need_text(req.get("message"), "Message")
    data = msg.encode("utf-8")
    p(f'Message ({len(data)} bytes): "{msg}"')
    p("Generated RSA-2048 key pair (public exponent 65537, OAEP hash SHA-256)")
    kp = rsa.generate_keypair()
    spki = rsa.export_spki_der(kp)
    p(f"Public key (DER, {len(spki)} bytes): {spki.hex().upper()[:64]}...")
    ct = rsa.oaep_encrypt(kp, data)
    import base64

    ct_b64 = base64.b64encode(ct).decode("ascii")
    p(f"RSA-OAEP encrypted ({len(ct)} bytes): {ct_b64}")
    back = rsa.oaep_decrypt(kp, ct).decode("utf-8")
    p(f'Decrypted with the private key: "{back}"', "ok")
    kp2 = rsa.generate_keypair()
    try:
        rsa.oaep_decrypt(kp2, ct)
        p("Decrypt with a DIFFERENT private key unexpectedly succeeded", "err")
    except rsa.RsaError:
        p("Decrypt with a DIFFERENT private key: rejected (OAEP padding check failed) - caught, app keeps running", "ok")
    try:
        rsa.oaep_encrypt(kp, bytes(200))
        p("Encrypting 200 bytes unexpectedly succeeded", "err")
    except rsa.RsaError:
        p("Try to encrypt 200 bytes (OAEP limit is 190): rejected (message too long) - RSA only carries small payloads", "ok")
    return pr


# ---------------- Hybrid encryption ----------------


def _hybrid_demo(req):
    pr = Printer()
    p = pr.p
    msg = _need_text(req.get("message"), "Data")
    data = msg.encode("utf-8")
    p(f'Data ({len(data)} bytes): "{msg}"')
    aes_key = secrets.token_bytes(32)
    p(f"Fresh AES-256 session key (32 bytes): {aes_key.hex().upper()}")
    nonce = secrets.token_bytes(12)
    ct_with_tag = aes.gcm_encrypt(aes_key, nonce, data)
    ct, tag = ct_with_tag[:-16], ct_with_tag[-16:]
    p(f"Fresh 96-bit nonce: {nonce.hex().upper()}")
    p(f"AES-GCM ciphertext ({len(ct)} bytes): {ct.hex().upper()}")
    p(f"AES-GCM auth tag (16 bytes): {tag.hex().upper()}")
    p("Recipient generated an RSA-2048 key pair (private key never leaves the recipient)")
    kp = rsa.generate_keypair()
    wrapped = rsa.oaep_encrypt(kp, aes_key)
    import base64

    wrapped_b64 = base64.b64encode(wrapped).decode("ascii")
    p(f"AES key wrapped with RSA-OAEP ({len(wrapped)} bytes): {wrapped_b64}")
    p(f"What travels on the wire: wrapped key + nonce {nonce.hex().upper()} + ciphertext - the AES key itself never travels in the clear")
    unwrapped = rsa.oaep_decrypt(kp, wrapped)
    unwrapped_hex = unwrapped.hex().upper()
    p(f"Recipient unwraps the AES key with the private key: {unwrapped_hex}")
    ok = unwrapped_hex == aes_key.hex().upper()
    p(f"Unwrapped key matches the original session key: {'YES' if ok else 'NO'}", "ok" if ok else "err")
    decrypted = aes.gcm_decrypt(aes_key, nonce, ct_with_tag).decode("utf-8")
    p(f'Data decrypted with the unwrapped key: "{decrypted}"', "ok")
    kp2 = rsa.generate_keypair()
    try:
        rsa.oaep_decrypt(kp2, wrapped)
        p("Unwrap with a WRONG private key unexpectedly succeeded", "err")
    except rsa.RsaError:
        p("Unwrap with a WRONG private key: rejected (OAEP padding check failed) - caught", "ok")
    tampered = bytearray(ct_with_tag)
    tampered[1] ^= 0x80
    try:
        aes.gcm_decrypt(aes_key, nonce, bytes(tampered))
        p("Tampered data unexpectedly decrypted", "err")
    except ValueError as e:
        p(f"Tampered ciphertext byte: GCM authentication fails ({e}) - caught", "ok")
    return pr


# ---------------- Hash & HMAC ----------------


def _hash_demo(req):
    pr = Printer()
    p = pr.p
    msg = _need_text(req.get("message"), "Message")
    p(f'Message: "{msg}"')
    d1 = hashing.sha256_hex(msg)
    p(f"SHA-256 digest: {d1}")
    msg2 = _flip_first_char(msg)
    p(f'One character changed: "{msg2}"')
    d2 = hashing.sha256_hex(msg2)
    p(f"New digest: {d2}")
    diff = hashing.hex_bit_diff(d1, d2)
    p(f"Differing bits between the two digests: {diff} of 256 (avalanche effect)", "ok")
    key_text = _need_text(req.get("key"), "HMAC key")
    tag = hashing.hmac_sha256_hex(key_text, msg)
    p(f'HMAC-SHA-256 with key "{key_text}": {tag}')
    v1 = hashing.hmac_verify_hex(key_text, msg, tag)
    p(f"Verify with the same key and message: {'VALID' if v1 else 'INVALID'}", "ok" if v1 else "err")
    v2 = hashing.hmac_verify_hex(key_text, msg2, tag)
    p(f"Verify after tampering the message: {'VALID' if v2 else 'INVALID'}", "err" if v2 else "ok")
    v3 = hashing.hmac_verify_hex(key_text + "x", msg, tag)
    p(f"Verify with the wrong key: {'VALID' if v3 else 'INVALID'}", "err" if v3 else "ok")
    return pr


# ---------------- OTP ----------------


def _otp_demo(req):
    pr = Printer()
    p, note = pr.p, pr.note

    if req.get("action") not in ("run", "rfc"):
        raise DemoError("Action must be run or rfc.")

    if req.get("action") == "rfc":
        secret = "12345678901234567890".encode("utf-8")
        p('RFC 4226 Appendix D test vector (published test secret "12345678901234567890")')
        expected = ["755224", "287082", "359152", "969429", "338314"]
        all_ok = True
        for c in range(len(expected)):
            t = otp.hotp_trace(secret, c)
            good = t["code"] == expected[c]
            all_ok = all_ok and good
            p(
                f"counter {c}: HMAC = {t['hmac_hex']}, offset = {t['offset']}, 31-bit value = {t['bin']}, "
                f"code = {t['code']} (expected {expected[c]}) - {'MATCH' if good else 'MISMATCH'}",
                "" if good else "err",
            )
        if all_ok:
            p("All 5 RFC vectors match - the HOTP implementation is verified.", "ok")
        else:
            p("RFC vector MISMATCH!", "err")
        return pr

    secret = otp.generate_secret(20)
    p(f"Generated 20-byte secret (Base32, shown once): {otp.base32_encode(secret)}")
    for c in (0, 1, 2):
        t = otp.hotp_trace(secret, c)
        p(f"HOTP counter {c}: counter = {t['counter_hex']}, HMAC-SHA-1 = {t['hmac_hex']}")
        note(f"offset nibble = {t['offset']}, 31-bit value = {t['bin']}, code = {t['code']}")
    now = int(time.time())
    counter = now // otp.TOTP_STEP
    code = otp.totp(secret, now)
    p(
        f"TOTP now: unix time {now}, counter = floor(time / 30) = {counter}, "
        f"code = {code} (valid ~{otp.TOTP_STEP - (now % otp.TOTP_STEP)} more seconds)",
        "ok",
    )
    v1 = otp.verify_totp(secret, code, now)
    p(f"Verify the live code: {'VALID' if v1['valid'] else 'INVALID'}", "ok" if v1["valid"] else "err")
    wrong = "000001" if code == "000000" else "000000"
    v2 = otp.verify_totp(secret, wrong, now)
    if v2["valid"]:
        p(f'Verify a wrong code "{wrong}": VALID', "err")
    else:
        p(f'Verify a wrong code "{wrong}": INVALID ({v2["reason"]})', "ok")
    old = otp.totp(secret, now - 5 * otp.TOTP_STEP)
    v3 = otp.verify_totp(secret, old, now)
    if v3["valid"]:
        p(f"Verify a code from 5 steps ago (expired): VALID", "err")
    else:
        p(f"Verify a code from 5 steps ago (expired): INVALID ({v3['reason']})", "ok")
    return pr


# ---------------- dispatcher ----------------


def run_demo(req):
    """Runs one demo request; returns {"lines": [...], "result": {...}}."""
    demo = str(req.get("demo") or "")
    handlers = {
        "classical": _classical_demo,
        "des": _des_demo,
        "aes": _aes_demo,
        "rsa": _rsa_demo,
        "hybrid": _hybrid_demo,
        "hash": _hash_demo,
        "otp": _otp_demo,
    }
    handler = handlers.get(demo)
    if handler is None:
        raise DemoError(f"Unknown demo: {demo or '(none)'}")
    pr = handler(req)
    return {"lines": pr.lines, "result": getattr(pr, "result", {})}
