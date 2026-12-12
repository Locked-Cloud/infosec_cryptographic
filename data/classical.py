import random
import string
from collections import Counter

ALPHABET = string.ascii_uppercase

# English letters from the most common to the rarest.
# Used by the frequency analysis attack: the most common letter of the
# ciphertext is guessed as E, the next one as T, and so on down the list.
ENGLISH_FREQ_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"


# ==================================================================
# Caesar - every letter moves forward by the same shift k.
# ==================================================================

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
    # decryption is the same loop with the shift subtracted
    return caesar_encrypt(text, -int(shift))


# ==================================================================
# Monoalphabetic substitution - one shuffled alphabet replaces A-Z.
# The key is a permutation of the 26 letters (the lab files shuffle
# the alphabet to create one). str.maketrans pairs every plain letter
# with its key letter, translate applies the whole table in one call.
# ==================================================================

def generate_mono_key():
    # shuffle a copy of the alphabet -> a random permutation of A-Z
    letters = list(ALPHABET)
    random.shuffle(letters)
    return "".join(letters)


def validate_mono_key(key):
    key = str(key).upper()
    if len(key) != 26 or set(key) != set(ALPHABET):
        raise ValueError("Key must be a permutation of the 26 letters A - Z.")
    return key


def mono_encrypt(text, key):
    key = validate_mono_key(key)
    table = str.maketrans(ALPHABET + ALPHABET.lower(), key + key.lower())
    return str(text).translate(table)


def mono_decrypt(ciphertext, key):
    key = validate_mono_key(key)
    # same table, other direction: key letter -> plain letter
    table = str.maketrans(key + key.lower(), ALPHABET + ALPHABET.lower())
    return str(ciphertext).translate(table)


def frequency_analysis(ciphertext):
    # count how often every letter appears, rank them from most common to
    # least common, and map the ranking onto the English frequency order
    letters = []
    for c in str(ciphertext).upper():
        if c in ALPHABET:
            letters.append(c)

    counts = Counter(letters)

    ranked = []
    for c, count in counts.most_common():
        ranked.append(c)
    # letters that never show up are the rarest, they go to the end
    for c in ALPHABET:
        if c not in ranked:
            ranked.append(c)

    guess = {}
    for i, c in enumerate(ranked):
        guess[c] = ENGLISH_FREQ_ORDER[i]

    table = str.maketrans(
        "".join(guess) + "".join(guess).lower(),
        "".join(guess.values()) + "".join(guess.values()).lower(),
    )
    guessed_text = str(ciphertext).translate(table)

    return {"counts": counts, "ranked": ranked, "guess": guess, "guessed_text": guessed_text}


# ==================================================================
# Playfair - a 5x5 square of letters built from the key (J is merged
# into I so 25 letters fill the square). The text is split into pairs
# and every pair is replaced using the square:
#   same row     -> the letters to the right (encrypt) / left (decrypt)
#   same column  -> the letters below (encrypt) / above (decrypt)
#   rectangle    -> the letters in the same row but the other column
# ==================================================================

PF_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # the alphabet without J


def playfair_normalize(text):
    # upper case letters only, J is read as I
    return "".join(c for c in str(text).upper().replace("J", "I") if "A" <= c <= "Z")


def playfair_square(key):
    # key letters first (no duplicates), then the rest of the alphabet
    key = str(key).upper().replace("J", "I")
    matrix_letters = ""
    for char in key:
        if "A" <= char <= "Z" and char not in matrix_letters:
            matrix_letters += char
    for char in PF_ALPHABET:
        if char not in matrix_letters:
            matrix_letters += char
    matrix = []
    for i in range(0, 25, 5):
        matrix.append(matrix_letters[i:i + 5])
    return matrix


def playfair_digraphs(normalized):
    # split into pairs; a doubled letter or a lonely last letter gets a
    # filler between the two letters (X, or Q after an X)
    pairs = []
    i = 0
    while i < len(normalized):
        first = normalized[i]
        if i + 1 >= len(normalized):
            pairs.append(first + ("Q" if first == "X" else "X"))
            i += 1
        elif first == normalized[i + 1]:
            pairs.append(first + ("Q" if first == "X" else "X"))
            i += 1
        else:
            pairs.append(normalized[i:i + 2])
            i += 2
    return pairs


def find_in_square(square, char):
    for row in range(5):
        for col in range(5):
            if square[row][col] == char:
                return row, col
    raise ValueError(f"Letter {char} not found in Playfair square.")


def process_pair(pair, square, direction):
    a, b = pair
    row1, col1 = find_in_square(square, a)
    row2, col2 = find_in_square(square, b)
    shift = -1 if direction == "decrypt" else 1
    if row1 == row2:
        return square[row1][(col1 + shift) % 5] + square[row2][(col2 + shift) % 5]
    elif col1 == col2:
        return square[(row1 + shift) % 5][col1] + square[(row2 + shift) % 5][col2]
    else:
        return square[row1][col2] + square[row2][col1]


def pair_rule(square, a, b, direction):
    row1, col1 = find_in_square(square, a)
    row2, col2 = find_in_square(square, b)
    if row1 == row2:
        return "same row -> shift right" if direction == "encrypt" else "same row -> shift left"
    if col1 == col2:
        return "same column -> shift down" if direction == "encrypt" else "same column -> shift up"
    return "rectangle -> take the opposite corners"


def playfair_encrypt(text, key):
    square = playfair_square(key)
    pairs = playfair_digraphs(playfair_normalize(text))
    result = ""
    for pair in pairs:
        result += process_pair(pair, square, "encrypt")
    return result


def playfair_decrypt(ciphertext, key):
    square = playfair_square(key)
    clean = playfair_normalize(ciphertext)
    if len(clean) % 2 != 0:
        raise ValueError("Playfair ciphertext must have an even number of letters.")
    result = ""
    for i in range(0, len(clean), 2):
        result += process_pair(clean[i:i + 2], square, "decrypt")
    return result


# ==================================================================
# Columnar transposition - the letters are written row by row into a
# rectangle as wide as the keyword, then read out column by column,
# in the order the keyword letters would be sorted alphabetically.
# ==================================================================

def transposition_normalize(text):
    return "".join(c for c in str(text).upper() if "A" <= c <= "Z")


def transposition_column_order(key):
    # sort the keyword letter positions alphabetically, ties keep their
    # original order - the result is the list of column indexes to read
    letters = transposition_normalize(key)
    if not letters:
        raise ValueError("Transposition key must contain at least one letter.")
    return [idx for idx, _ in sorted(enumerate(letters), key=lambda t: (t[1], t[0]))]


def transposition_encrypt(text, key):
    order = transposition_column_order(key)
    cols = len(order)
    letters = transposition_normalize(text)
    if not letters:
        raise ValueError("Plaintext must contain at least one letter (A-Z).")
    rows = -(-len(letters) // cols)  # ceil division
    padded = letters.ljust(rows * cols, "X")  # X pads the last row
    grid = [list(padded[r * cols:r * cols + cols]) for r in range(rows)]
    out = []
    for col in order:
        for r in range(rows):
            out.append(grid[r][col])
    return {
        "cipher": "".join(out),
        "rows": rows,
        "cols": cols,
        "padded": padded,
        "order": order,
        "grid": grid,
    }


def transposition_decrypt(cipher, key):
    order = transposition_column_order(key)
    cols = len(order)
    clean = transposition_normalize(cipher)
    rows = -(-len(clean) // cols)
    grid = [["" for _ in range(cols)] for _ in range(rows)]
    pos = 0
    for col in order:
        for r in range(rows):
            grid[r][col] = clean[pos] if pos < len(clean) else ""
            pos += 1
    text = "".join("".join(row) for row in grid)
    return text.rstrip("X")
