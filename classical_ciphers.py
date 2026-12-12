"""Manual classical ciphers (no cryptographic libraries)."""

import random
import string

ALPHABET = string.ascii_uppercase


# --- 1. Caesar ---

def caesar_encrypt(text, shift):
    if not text:
        raise ValueError("Text cannot be empty.")
    k = int(shift) % 26
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + k) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -int(shift))


# --- 2. Monoalphabetic ---

def check_mono_key(key):
    key = key.strip().upper()
    if len(key) != 26 or not key.isalpha() or len(set(key)) != 26:
        raise ValueError("Key must contain 26 unique letters (A-Z).")
    return key


def random_mono_key():
    letters = list(ALPHABET)
    random.shuffle(letters)
    return "".join(letters)


def mono_encrypt(text, key):
    if not text:
        raise ValueError("Text cannot be empty.")
    k = check_mono_key(key)
    table = str.maketrans(ALPHABET + ALPHABET.lower(), k + k.lower())
    return text.translate(table)


def mono_decrypt(text, key):
    if not text:
        raise ValueError("Text cannot be empty.")
    k = check_mono_key(key)
    table = str.maketrans(k + k.lower(), ALPHABET + ALPHABET.lower())
    return text.translate(table)


# --- 3. Playfair ---

def playfair_matrix(keyword):
    cleaned = [ch for ch in keyword.upper() if ch in ALPHABET]
    if not cleaned:
        raise ValueError("Keyword must contain at least one letter (A-Z).")
    letters = []
    for ch in cleaned + list("ABCDEFGHIKLMNOPQRSTUVWXYZ"):  # J merged into I
        ch = "I" if ch == "J" else ch
        if ch not in letters:
            letters.append(ch)
    grid = [letters[i * 5 : (i + 1) * 5] for i in range(5)]
    pos = {grid[r][c]: (r, c) for r in range(5) for c in range(5)}
    return grid, pos


def playfair_prepare(text):
    letters = ["I" if ch == "J" else ch for ch in text.upper() if ch in ALPHABET]
    if not letters:
        raise ValueError("Text must contain at least one letter.")
    pairs, i = [], 0
    while i < len(letters):
        a = letters[i]
        b = letters[i + 1] if i + 1 < len(letters) else None
        if b is None or a == b:
            pairs.append(a + ("Q" if a == "X" else "X"))
            i += 1
        else:
            pairs.append(a + b)
            i += 2
    return pairs


def _playfair_step(pairs, grid, pos, step):
    out = []
    for a, b in pairs:
        r1, c1 = pos[a]
        r2, c2 = pos[b]
        if r1 == r2:
            out.append(grid[r1][(c1 + step) % 5] + grid[r2][(c2 + step) % 5])
        elif c1 == c2:
            out.append(grid[(r1 + step) % 5][c1] + grid[(r2 + step) % 5][c2])
        else:
            out.append(grid[r1][c2] + grid[r2][c1])
    return "".join(out)


def playfair_encrypt(text, keyword):
    grid, pos = playfair_matrix(keyword)
    pairs = playfair_prepare(text)
    return _playfair_step(pairs, grid, pos, 1), grid, pairs


def playfair_decrypt(text, keyword):
    grid, pos = playfair_matrix(keyword)
    letters = ["I" if ch == "J" else ch for ch in text.upper() if ch in ALPHABET]
    if not letters or len(letters) % 2 != 0:
        raise ValueError("Playfair ciphertext must have an even number of letters.")
    pairs = [letters[i] + letters[i + 1] for i in range(0, len(letters), 2)]
    return _playfair_step(pairs, grid, pos, -1)


# --- 4. Columnar Transposition ---

def _column_order(key):
    key = key.strip().upper()
    if len(key) < 2:
        raise ValueError("Key must be at least 2 characters.")
    return [idx for idx, _ in sorted(enumerate(key), key=lambda x: (x[1], x[0]))]


def transposition_encrypt(text, key, pad_char="X"):
    if not text:
        raise ValueError("Text cannot be empty.")
    order = _column_order(key)
    cols = len(order)
    padded = text + pad_char * ((cols - len(text) % cols) % cols)
    return "".join(padded[c::cols] for c in order)


def transposition_decrypt(text, key, pad_char="X", strip_padding=False):
    if not text:
        raise ValueError("Text cannot be empty.")
    order = _column_order(key)
    cols = len(order)
    if len(text) % cols != 0:
        raise ValueError(f"Ciphertext length must be a multiple of {cols}.")
    rows = len(text) // cols
    grid = [[""] * cols for _ in range(rows)]
    pos = 0
    for c in order:
        for r in range(rows):
            grid[r][c] = text[pos]
            pos += 1
    plain = "".join("".join(row) for row in grid)
    return plain.rstrip(pad_char) if strip_padding else plain
