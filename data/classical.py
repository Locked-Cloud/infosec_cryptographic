# -*- coding: utf-8 -*-
# Classical ciphers implemented manually (no cryptographic library).

import random
import string

ALPHABET = string.ascii_uppercase
PF_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # I and J merged


# --- 1. Caesar ---

def caesar_encrypt(text, shift):
    k = ((int(shift) % 26) + 26) % 26
    result = ""
    for char in str(text):
        if "A" <= char <= "Z":
            result += chr((ord(char) + k - 65) % 26 + 65)
        elif "a" <= char <= "z":
            result += chr((ord(char) + k - 97) % 26 + 97)
        else:
            result += char
    return result


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -int(shift))


# --- 2. Monoalphabetic ---

def generate_mono_key():
    letters = list(ALPHABET)
    random.shuffle(letters)
    return "".join(letters)


def validate_mono_key(key):
    key = str(key).strip().upper()
    if len(key) != 26 or not key.isalpha() or set(key) != set(ALPHABET):
        raise ValueError("Key must be a permutation of the 26 letters A-Z.")
    return key


def mono_encrypt(text, key):
    key = validate_mono_key(key)
    table = str.maketrans(ALPHABET + ALPHABET.lower(), key + key.lower())
    return str(text).translate(table)


def mono_decrypt(ciphertext, key):
    key = validate_mono_key(key)
    table = str.maketrans(key + key.lower(), ALPHABET + ALPHABET.lower())
    return str(ciphertext).translate(table)


# --- 3. Playfair ---

def playfair_normalize(text):
    return "".join(c for c in str(text).upper().replace("J", "I") if "A" <= c <= "Z")


def playfair_square(key):
    key = str(key).upper().replace("J", "I")
    matrix_letters = ""
    for char in key:
        if "A" <= char <= "Z" and char not in matrix_letters:
            matrix_letters += char
    for char in PF_ALPHABET:
        if char not in matrix_letters:
            matrix_letters += char
    return [matrix_letters[i:i + 5] for i in range(0, 25, 5)]


def playfair_digraphs(normalized):
    pairs = []
    i = 0
    while i < len(normalized):
        first = normalized[i]
        if i + 1 >= len(normalized) or first == normalized[i + 1]:
            pairs.append(first + ("Q" if first == "X" else "X"))
            i += 1
        else:
            pairs.append(normalized[i:i + 2])
            i += 2
    return pairs


def _find_in_square(square, char):
    for row in range(5):
        for col in range(5):
            if square[row][col] == char:
                return row, col
    raise ValueError(f"Letter {char} not found in Playfair square.")


def _process_pair(pair, square, direction):
    r1, c1 = _find_in_square(square, pair[0])
    r2, c2 = _find_in_square(square, pair[1])
    shift = -1 if direction == "decrypt" else 1
    if r1 == r2:
        return square[r1][(c1 + shift) % 5] + square[r2][(c2 + shift) % 5]
    if c1 == c2:
        return square[(r1 + shift) % 5][c1] + square[(r2 + shift) % 5][c2]
    return square[r1][c2] + square[r2][c1]


def playfair_encrypt(text, key):
    norm = playfair_normalize(text)
    if not norm:
        raise ValueError("Plaintext must contain at least one letter (A-Z).")
    if not playfair_normalize(key):
        raise ValueError("Keyword must contain at least one letter (A-Z).")
    square = playfair_square(key)
    pairs = playfair_digraphs(norm)
    return "".join(_process_pair(p, square, "encrypt") for p in pairs)


def playfair_decrypt(ciphertext, key):
    clean = playfair_normalize(ciphertext)
    if not clean or len(clean) % 2 != 0:
        raise ValueError("Playfair ciphertext must have an even, non-zero number of letters.")
    if not playfair_normalize(key):
        raise ValueError("Keyword must contain at least one letter (A-Z).")
    square = playfair_square(key)
    return "".join(_process_pair(clean[i:i + 2], square, "decrypt") for i in range(0, len(clean), 2))


# --- 4. Columnar Transposition ---

def transposition_normalize(text):
    return "".join(c for c in str(text).upper() if "A" <= c <= "Z")


def transposition_column_order(key):
    letters = transposition_normalize(key)
    if len(letters) < 2:
        raise ValueError("Transposition key must contain at least 2 letters (A-Z).")
    return [idx for idx, _ in sorted(enumerate(letters), key=lambda t: (t[1], t[0]))]


def transposition_encrypt(text, key):
    order = transposition_column_order(key)
    cols = len(order)
    letters = transposition_normalize(text)
    if not letters:
        raise ValueError("Plaintext must contain at least one letter (A-Z).")
    rows = -(-len(letters) // cols)
    padded = letters.ljust(rows * cols, "X")
    grid = [list(padded[r * cols:r * cols + cols]) for r in range(rows)]
    cipher = "".join(grid[r][col] for col in order for r in range(rows))
    return {"cipher": cipher, "rows": rows, "cols": cols, "padded": padded, "order": order, "grid": grid}


def transposition_decrypt(cipher, key):
    order = transposition_column_order(key)
    cols = len(order)
    clean = transposition_normalize(cipher)
    if not clean or len(clean) % cols != 0:
        raise ValueError(f"Ciphertext length must be a non-zero multiple of {cols}.")
    rows = len(clean) // cols
    grid = [["" for _ in range(cols)] for _ in range(rows)]
    pos = 0
    for col in order:
        for r in range(rows):
            grid[r][col] = clean[pos]
            pos += 1
    return "".join("".join(row) for row in grid).rstrip("X")
