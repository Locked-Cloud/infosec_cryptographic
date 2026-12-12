# -*- coding: utf-8 -*-
# AES-256-GCM written by hand, the same way as the other ciphers in this
# project: the standard tables are written out and every step is a small
# visible function. GCM decryption runs the cipher forward only - the tag
# check protects the data and the counters rebuild the same keystream.

import secrets

# ==================================================================
# The S-box: every byte is replaced through this fixed table.
# 256 values, 16 rows x 16 columns: the byte 0xAB reads row A, column B.
# ==================================================================

SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

# round constants for the key expansion, one per new key word group
# (AES-256 adds a constant every 4th word, so 7 are enough for 14 rounds)
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


# ==================================================================
# GF(2^8) arithmetic - MixColumns multiplies bytes in a field where
# addition is XOR and there are no carries. xtime doubles a byte:
# shift left one bit, and if bit 8 fell off, wrap it back with 0x1B.
# ==================================================================

def xtime(a):
    a = a << 1
    if a & 0x100:
        a = (a ^ 0x1B) & 0xFF
    return a


def gmul(a, b):
    # schoolbook multiplication: XOR a into the result for every set bit of b
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


# ==================================================================
# Key expansion - the 32-byte key grows into 60 words of 4 bytes.
# The first 8 words are the key itself. Every new word is the previous
# word XORed with the word 8 positions back; every 4th word is first
# rotated and substituted through the S-box (AES-256 substitutes an
# extra word at every 8th+4 position), every 8th word also mixes in
# a round constant. 4 words per round -> 14 rounds plus the first XOR.
# ==================================================================

def key_expansion(key):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes.")
    words = []
    for i in range(8):
        words.append(list(key[4 * i:4 * i + 4]))

    rcon_i = 0
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            # rotate the word one byte to the left, then substitute every byte
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[rcon_i]
            rcon_i += 1
        elif i % 8 == 4:
            # AES-256 only: an extra substitution without the rotation
            temp = [SBOX[b] for b in temp]
        new_word = []
        for a, b in zip(words[i - 8], temp):
            new_word.append(a ^ b)
        words.append(new_word)
    return words


# ==================================================================
# The four steps of one AES round, working on the 16-byte state.
# The state is stored column by column: state[4*c + r] is row r of column c.
# ==================================================================

def sub_bytes(state):
    for i in range(16):
        state[i] = SBOX[state[i]]


def shift_rows(state):
    # row r of the state slides left by r places
    old = state[:]
    for c in range(4):
        for r in range(4):
            state[4 * c + r] = old[4 * ((c + r) % 4) + r]


def mix_columns(state):
    # every column is multiplied by the fixed circulating matrix 2,3,1,1
    for c in range(4):
        col = state[4 * c:4 * c + 4]
        state[4 * c + 0] = gmul(col[0], 2) ^ gmul(col[1], 3) ^ col[2] ^ col[3]
        state[4 * c + 1] = col[0] ^ gmul(col[1], 2) ^ gmul(col[2], 3) ^ col[3]
        state[4 * c + 2] = col[0] ^ col[1] ^ gmul(col[2], 2) ^ gmul(col[3], 3)
        state[4 * c + 3] = gmul(col[0], 3) ^ col[1] ^ col[2] ^ gmul(col[3], 2)


def add_round_key(state, rnd, words):
    # XOR the state with the 4 key words of this round
    for c in range(4):
        for r in range(4):
            state[4 * c + r] ^= words[4 * rnd + c][r]


def encrypt_block(block, words):
    # one 16-byte block: AddRoundKey, then 13 full rounds
    # (SubBytes, ShiftRows, MixColumns, AddRoundKey), then a final round
    # without MixColumns
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes.")
    state = list(block)
    add_round_key(state, 0, words)
    for rnd in range(1, 14):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, rnd, words)
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, 14, words)
    return bytes(state)


# ==================================================================
# GCM mode.
# Encryption = CTR mode: AES encrypts counter blocks (J0+1, J0+2, ...)
# and the keystream is XORed with the data, so the cipher only ever
# runs forward. Authentication = GHASH: every block is XORed into an
# accumulator and multiplied by H (= the encryption of the all-zero
# block) in GF(2^128). The tag = GHASH result XOR encryption of J0,
# so flipping any bit of the ciphertext breaks the tag.
# ==================================================================

def gf128_mult(x, y):
    # z accumulates v whenever the matching bit of y is 1; v shifts right
    # one bit each step and wraps with R = 0xE1 followed by 120 zero bits
    r = 0xE1 << 120
    z = 0
    v = x
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v = v >> 1
    return z


def ghash(h, aad, ct):
    y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            block = int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big")
            y = gf128_mult(y ^ block, h)
    # the last block carries the bit lengths of the two inputs
    len_block = ((len(aad) * 8) << 64) | (len(ct) * 8)
    y = gf128_mult(y ^ len_block, h)
    return y


def inc32(counter):
    # only the lowest 32 bits of the counter block increment
    return (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)


def ctr_xor(words, icb, data):
    out = bytearray()
    counter = icb
    for i in range(0, len(data), 16):
        counter = inc32(counter)
        keystream = encrypt_block(counter.to_bytes(16, "big"), words)
        chunk = data[i:i + 16]
        for a, b in zip(chunk, keystream):
            out.append(a ^ b)
    return bytes(out)


def gcm_encrypt(key, nonce, plaintext, aad=b""):
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes (96 bits).")
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes.")
    words = key_expansion(key)
    h = int.from_bytes(encrypt_block(b"\x00" * 16, words), "big")
    # J0 = the nonce followed by a 1 in the last 32 bits
    j0 = (int.from_bytes(nonce, "big") << 32) | 1
    ct = ctr_xor(words, j0, plaintext)
    s = ghash(h, aad, ct)
    tag_base = int.from_bytes(encrypt_block(j0.to_bytes(16, "big"), words), "big")
    tag = (tag_base ^ s).to_bytes(16, "big")
    return ct + tag


def gcm_decrypt(key, nonce, data, aad=b""):
    # data = ciphertext with the 16-byte tag at the end
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes.")
    if len(data) < 16:
        raise ValueError("GCM data is shorter than the 16-byte tag.")
    words = key_expansion(key)
    ct, tag = data[:-16], data[-16:]
    h = int.from_bytes(encrypt_block(b"\x00" * 16, words), "big")
    j0 = (int.from_bytes(nonce, "big") << 32) | 1
    s = ghash(h, aad, ct)
    tag_base = int.from_bytes(encrypt_block(j0.to_bytes(16, "big"), words), "big")
    expected = (tag_base ^ s).to_bytes(16, "big")
    if expected != tag:
        raise ValueError("GCM tag mismatch")
    # tag ok -> the ciphertext is authentic, rebuild the keystream
    return ctr_xor(words, j0, ct)


def random_bytes(n):
    return secrets.token_bytes(n)


if __name__ == "__main__":
    # quick check: the published AES-256 single block example
    words = key_expansion(bytes(range(32)))
    ct = encrypt_block(bytes.fromhex("00112233445566778899AABBCCDDEEFF"), words)
    print(f"AES-256 single block: {ct.hex().upper()}")

    assert ct.hex().upper() == "8EA2B7CA516745BFEAFC49904B496089"

    data = gcm_encrypt(b"\x00" * 32, b"\x00" * 12, b"hello")
    assert gcm_decrypt(b"\x00" * 32, b"\x00" * 12, data) == b"hello"

    print("All tests passed!")
