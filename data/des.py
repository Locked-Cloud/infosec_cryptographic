import re
# DES standard tables. Bit positions are numbered from 1, starting at the leftmost bit.
IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]

FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]

E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]

P = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]

PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]

PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

SBOXES = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
]


def _hex(value, width):
    return format(value, f"0{width}X")


def permute(value, table, input_size):
    result = 0
    for position in table:
        result = (result << 1) | ((value >> (input_size - position)) & 1)
    return result


def left_rotate28(value, shifts):
    s = shifts % 28
    mask = (1 << 28) - 1
    return ((value << s) | (value >> (28 - s))) & mask


def generate_round_keys(key):
    key56 = permute(key, PC1, 64)
    c = key56 >> 28
    d = key56 & ((1 << 28) - 1)
    keys = []
    for shift in SHIFTS:
        c = left_rotate28(c, shift)
        d = left_rotate28(d, shift)
        keys.append(permute((c << 28) | d, PC2, 56))
    return keys, key56, key56 >> 28, key56 & ((1 << 28) - 1)


def feistel(r, subkey):
    expanded = permute(r, E, 32)
    mixed = expanded ^ subkey
    substituted = 0
    sboxes = []
    for i in range(8):
        shift = 42 - 6 * i
        six_bits = (mixed >> shift) & 0b111111
        row = ((six_bits & 0b100000) >> 4) | (six_bits & 1)
        column = (six_bits >> 1) & 0b1111
        four_bit = SBOXES[i][row][column]
        substituted = (substituted << 4) | four_bit
        sboxes.append({
            "box": i + 1,
            "input": _hex(six_bits, 2),
            "row": row,
            "column": column,
            "out": _hex(four_bit, 1),
        })
    f = permute(substituted, P, 32)
    return expanded, mixed, substituted, f, sboxes


def des_block(block, round_keys, collect_trace=False):
    ip_block = permute(block, IP, 64)
    l = ip_block >> 32
    r = ip_block & 0xFFFFFFFF
    rounds = []
    for i, subkey in enumerate(round_keys):
        expanded, mixed, substituted, f, sboxes = feistel(r, subkey)
        new_l = r
        new_r = l ^ f
        if collect_trace:
            rounds.append({
                "round": i + 1,
                "subkey": _hex(subkey, 12),
                "Rprev": _hex(r, 8),
                "Lprev": _hex(l, 8),
                "expanded": _hex(expanded, 12),
                "mixed": _hex(mixed, 12),
                "substituted": _hex(substituted, 8),
                "f": _hex(f, 8),
                "L": _hex(new_l, 8),
                "R": _hex(new_r, 8),
                "sboxes": sboxes,
            })
        l = new_l
        r = new_r
    preoutput = (r << 32) | l  # final swap of halves
    result = permute(preoutput, FP, 64)
    return {
        "result": result,
        "rounds": rounds,
        "ip": _hex(ip_block, 16),
        "preoutput": _hex(preoutput, 16),
        "l16": _hex(l, 8),
        "r16": _hex(r, 8),
    }


def hex_to_big(s):
    clean = re.sub(r"^0x", "", str(s), flags=re.IGNORECASE)
    clean = re.sub(r"\s+", "", clean)
    if not re.fullmatch(r"[0-9a-fA-F]+", clean):
        raise ValueError("Input is not a valid hexadecimal string.")
    return int(clean, 16)


def des_encrypt_block_hex(plaintext_hex, key_hex, collect_trace=False):
    keys, key56, c0, d0 = generate_round_keys(hex_to_big(key_hex))
    res = des_block(hex_to_big(plaintext_hex), keys, collect_trace)
    res["ciphertext"] = _hex(res["result"], 16)
    res["key_trace"] = {"key56": _hex(key56, 14), "c0": _hex(c0, 7), "d0": _hex(d0, 7)}
    return res


def des_decrypt_block_hex(ciphertext_hex, key_hex, collect_trace=False):
    keys, _, _, _ = generate_round_keys(hex_to_big(key_hex))
    res = des_block(hex_to_big(ciphertext_hex), list(reversed(keys)), collect_trace)
    res["plaintext"] = _hex(res["result"], 16)
    return res


def text_to_hex_block(text):
    """Convert an ASCII/UTF-8 string to one 64-bit hex block (up to 8 bytes, padded with spaces)."""
    data = str(text).encode("utf-8")
    if len(data) > 8:
        raise ValueError("DES encrypts 8 bytes at a time - provide at most 8 characters.")
    block = bytearray(b" " * 8)  # pad with spaces
    block[: len(data)] = data
    return block.hex().upper()


def hex_block_to_text(hex_str):
    """Convert a 64-bit hex block back to text (trim padding spaces)."""
    data = bytes.fromhex(hex_str)
    return data.decode("utf-8").rstrip(" ")


def des_encrypt_text(text, key_hex):
    """Encrypt arbitrary-length UTF-8 text using 8-byte DES blocks with PKCS#7 padding."""
    raw = str(text).encode("utf-8")
    if not raw:
        raise ValueError("Plaintext cannot be empty.")
    pad_len = 8 - (len(raw) % 8)
    padded = raw + bytes([pad_len] * pad_len)
    keys, _, _, _ = generate_round_keys(hex_to_big(key_hex))
    out = bytearray()
    for i in range(0, len(padded), 8):
        block_int = int.from_bytes(padded[i:i + 8], "big")
        enc_int = des_block(block_int, keys)["result"]
        out.extend(enc_int.to_bytes(8, "big"))
    return out.hex().upper()


def des_decrypt_text(ciphertext_hex, key_hex):
    """Decrypt multi-block DES hex ciphertext and remove PKCS#7 padding."""
    clean = re.sub(r"\s+", "", str(ciphertext_hex or ""))
    if not clean or len(clean) % 16 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", clean):
        raise ValueError("DES ciphertext must be a non-empty multiple of 16 hex digits.")
    raw_ct = bytes.fromhex(clean)
    keys, _, _, _ = generate_round_keys(hex_to_big(key_hex))
    rev_keys = list(reversed(keys))
    out = bytearray()
    for i in range(0, len(raw_ct), 8):
        block_int = int.from_bytes(raw_ct[i:i + 8], "big")
        dec_int = des_block(block_int, rev_keys)["result"]
        out.extend(dec_int.to_bytes(8, "big"))
    pad_len = out[-1]
    if pad_len < 1 or pad_len > 8 or any(b != pad_len for b in out[-pad_len:]):
        raise ValueError("DES decryption failed: invalid padding or wrong key.")
    return bytes(out[:-pad_len]).decode("utf-8")


DES_TEST = {"plaintext": "0123456789ABCDEF", "key": "133457799BBCDFF1", "expected": "85E813540F0AB405"}
