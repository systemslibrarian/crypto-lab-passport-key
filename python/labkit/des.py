"""Two-key Triple-DES and the retail MAC in plain Python, for up to 1,000 keys at once.

For this classroom game only. Never use it to protect real data: DES is an old cipher with short keys.
tests/test_kit.py compares it with published values and with OpenSSL.

DES is slow in Python when it handles one key at a time, so this file handles all keys together.
One Python integer holds the first bit of every key, the next one holds the second bit of every key,
and so on. One "and" or "xor" of two such integers does the same step for all keys. Such an integer
is called a plane here.
"""

BLOCK = 8


def _table(text):
    """A table as the DES standard (FIPS 46-3) prints it. It counts bits from 1, and Python from 0."""
    return [int(number) - 1 for number in text.split()]


_IP = [first - 8 * step for first in (57, 59, 61, 63, 56, 58, 60, 62) for step in range(8)]
_IP_BACK = [_IP.index(bit) for bit in range(64)]
_E = [(4 * box + step) % 32 for box in range(8) for step in range(-1, 5)]
_P = _table("16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10 2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25")
_PC1 = _table("57 49 41 33 25 17 9 1 58 50 42 34 26 18 10 2 59 51 43 35 27 19 11 3 60 52 44 36 "
              "63 55 47 39 31 23 15 7 62 54 46 38 30 22 14 6 61 53 45 37 29 21 13 5 28 20 12 4")
_PC2 = _table("14 17 11 24 1 5 3 28 15 6 21 10 23 19 12 4 26 8 16 7 27 20 13 2 "
              "41 52 31 37 47 55 30 40 51 45 33 48 44 49 39 56 34 53 46 42 50 36 29 32")
_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_S_BOXES = (  # four rows of 16 values in each box, one hexadecimal digit for each value
    "e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d",
    "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
    "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c",
    "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
    "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453",
    "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
    "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c",
    "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b",
)


def _round_keys():
    """For every round, the positions of the 48 key bits that it uses."""
    left, right, rounds = _PC1[:28], _PC1[28:], []
    for shift in _SHIFTS:
        left, right = left[shift:] + left[:shift], right[shift:] + right[:shift]
        rounds.append([(left + right)[bit] for bit in _PC2])
    return rounds


def _choices(box):
    """For each output bit of an S-box: which last three input bits give 1, for each value of the first three."""
    def value(number):  # The first and the last input bit choose the row, the four bits between them the column.
        row, column = number >> 4 & 2 | number & 1, number >> 1 & 15
        return int(box[16 * row + column], 16)
    return [[(first, [last for last in range(8) if value(8 * first + last) >> bit & 1]) for first in range(8)]
            for bit in (3, 2, 1, 0)]


_ROUND_KEYS = _round_keys()
_S_CHOICES = [_choices(box) for box in _S_BOXES]


def _to_planes(rows):
    """Turn byte strings of one length into planes: plane number i holds bit i of every row."""
    joined = b"".join(rows)
    width = 8 * len(rows[0])
    text = format(int.from_bytes(joined, "big"), f"0{8 * len(joined)}b")
    return [int(text[bit::width], 2) for bit in range(width)]


def _to_rows(planes, count):
    """The opposite of _to_planes."""
    texts = [format(plane, f"0{count}b") for plane in planes]
    size = len(planes) // 8
    joined = int("".join(map("".join, zip(*texts))), 2).to_bytes(size * count, "big")
    return [joined[start:start + size] for start in range(0, len(joined), size)]


def _eight_cases(a, b, c, ones):
    """One plane for each value of three bits. It is 1 for the keys where the bits have this value."""
    not_a, not_b, not_c = a ^ ones, b ^ ones, c ^ ones
    pairs = (not_a & not_b, not_a & b, a & not_b, a & b)
    return [pair & bit for pair in pairs for bit in (not_c, c)]


def _des(block, key, ones, backwards=False):
    """DES on one block for every key. `block` and `key` have 64 planes each."""
    block = [block[bit] for bit in _IP]
    left, right = block[:32], block[32:]
    for round_key in reversed(_ROUND_KEYS) if backwards else _ROUND_KEYS:
        mixed = [right[bit] ^ key[key_bit] for bit, key_bit in zip(_E, round_key)]
        output = []
        for box, choices in enumerate(_S_CHOICES):
            a, b, c, d, e, f = mixed[6 * box:6 * box + 6]
            first, last = _eight_cases(a, b, c, ones), _eight_cases(d, e, f, ones)
            for choice in choices:
                result = 0
                for number, wanted in choice:
                    either = 0
                    for case in wanted:
                        either |= last[case]
                    result |= first[number] & either
                output.append(result)
        left, right = right, [plane ^ output[bit] for plane, bit in zip(left, _P)]
    block = right + left
    return [block[bit] for bit in _IP_BACK]


def _xor(a, b):
    return [x ^ y for x, y in zip(a, b)]


def _blocks(data, ones):
    """The blocks of one message as planes. Every key works on the same message."""
    bits = [ones if byte >> shift & 1 else 0 for byte in data for shift in range(7, -1, -1)]
    return [bits[start:start + 64] for start in range(0, len(bits), 64)]


def retail_mac(keys, message):
    """The 8-byte checksum of one message under each 16-byte key (ISO/IEC 9797-1 MAC algorithm 3)."""
    ones = (1 << len(keys)) - 1
    first, second = _to_planes([key[:8] for key in keys]), _to_planes([key[8:] for key in keys])
    padded = message + b"\x80" + bytes(-(len(message) + 1) % BLOCK)  # padding method 2
    chain = [0] * 64
    for block in _blocks(padded, ones):
        chain = _des(_xor(chain, block), first, ones)
    chain = _des(_des(chain, second, ones, backwards=True), first, ones)
    return _to_rows(chain, len(keys))


def _triple_des(key, data, backwards):
    """Two-key Triple-DES in CBC mode with an all-zero IV and no padding, for one key."""
    first, second = _to_planes([key[:8]]), _to_planes([key[8:]])
    chain, output = [0] * 64, []
    for block in _blocks(data, 1):
        text = block if backwards else _xor(chain, block)
        text = _des(text, first, 1, backwards)
        text = _des(text, second, 1, not backwards)
        text = _des(text, first, 1, backwards)
        if backwards:
            text, chain = _xor(chain, text), block
        else:
            chain = text
        output += text
    return _to_rows(output, 1)[0]


def encrypt(key, plaintext):
    return _triple_des(key, plaintext, backwards=False)


def decrypt(key, ciphertext):
    return _triple_des(key, ciphertext, backwards=True)
