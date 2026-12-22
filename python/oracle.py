"""The offline search game: one recorded Basic Access Control (BAC) message of an invented passport.

Every game invents a new specimen document. A reader proves to its chip that it knows the printed
data, and you record the message. Your job is to find the two document keys, K_Enc and K_MAC.

This file is a separate Python version of the game on the page. It uses only the Python standard
library and the small DES functions in labkit/des.py.
"""

import calendar
import hashlib
import secrets
from collections import namedtuple

from labkit import des

EXERCISES = ("bac-session",)

CALL_LIMIT = 256
BATCH_LIMIT = 1000
KEY_BYTES = 16
MESSAGE_LIMIT = 64
ANSWER_BYTES = 2 * KEY_BYTES  # K_Enc, then K_MAC

BIRTH_YEARS = range(1950, 2000)
EXPIRY_YEARS = range(2027, 2037)
SPECIMEN_MARK = "SPEC"  # Every document number starts with it, so nobody can take it for a real one.

# The dates are text in the form YYMMDD, as they are printed on the document.
Document = namedtuple("Document", "number birth expiry")
# What crosses the air: the chip's challenge RND.IC, the reader's message E_IFD and its checksum M_IFD.
Recorded = namedtuple("Recorded", "rnd_ic e_ifd m_ifd")
Result = namedtuple("Result", "won title detail")


def dates(year, months):
    """Every date of these months as YYMMDD."""
    return [f"{year % 100:02}{month:02}{day:02}"
            for month in months for day in range(1, calendar.monthrange(year, month)[1] + 1)]


def new_document():
    """A new invented document. Every date of the chosen year or month is equally likely."""
    return Document(
        number=SPECIMEN_MARK + "".join(secrets.choice("0123456789") for _ in range(5)),
        birth=secrets.choice(dates(secrets.choice(BIRTH_YEARS), range(1, 13))),
        expiry=secrets.choice(dates(secrets.choice(EXPIRY_YEARS), [secrets.choice(range(1, 13))])),
    )


def check_digit(field):
    """The check digit of one printed field: the weights 7, 3, 1 repeat, and the sum counts modulo 10."""
    values = [0 if character == "<" else int(character, 36) for character in field]
    return str(sum(value * (7, 3, 1)[place % 3] for place, value in enumerate(values)) % 10)


def mrz_information(document):
    """The 24 characters that the keys are made from: each field, followed by its check digit."""
    return "".join(field + check_digit(field) for field in document)


def document_keys(document):
    """K_Enc and K_MAC. The page also sets the parity bits, the lowest bit of every byte. DES ignores them."""
    seed = hashlib.sha1(mrz_information(document).encode("ascii")).digest()[:KEY_BYTES]
    return tuple(hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()[:KEY_BYTES] for counter in (1, 2))


def record_session(document, rnd_ic=None, rnd_ifd=None, k_ifd=None):
    """The chip sends RND.IC. The reader encrypts it together with its own random values and adds a checksum."""
    k_enc, k_mac = document_keys(document)
    rnd_ic = rnd_ic or secrets.token_bytes(8)
    e_ifd = des.encrypt(k_enc, (rnd_ifd or secrets.token_bytes(8)) + rnd_ic + (k_ifd or secrets.token_bytes(16)))
    return Recorded(rnd_ic, e_ifd, des.retail_mac([k_mac], e_ifd)[0])


def mac_matches(k_mac, recorded):
    """The first win condition: K_MAC gives the recorded checksum."""
    return des.retail_mac([k_mac], recorded.e_ifd)[0] == recorded.m_ifd


def message_opens(k_enc, recorded):
    """The second win condition: K_Enc decrypts the message, so the chip's challenge stands in its place."""
    return des.decrypt(k_enc, recorded.e_ifd)[8:16] == recorded.rnd_ic


def judge(answer, document, recorded):
    """Check one answer of 32 bytes and say in plain words what happened."""
    mac_right, enc_right = mac_matches(answer[KEY_BYTES:], recorded), message_opens(answer[:KEY_BYTES], recorded)
    dates_were = f" The date of birth was {document.birth} and the date of expiry was {document.expiry} (YYMMDD)."
    mac = f"K_MAC {'gives' if mac_right else 'does not give'} the recorded checksum M_IFD"
    enc = f"K_Enc {'decrypts' if enc_right else 'does not decrypt'} E_IFD to a message that contains RND.IC"
    if mac_right and enc_right:
        return Result(True, "Document keys recovered", f"{mac}, and {enc}.{dates_were}")
    if mac_right:
        return Result(False, "K_MAC is right, but K_Enc is wrong", f"{mac}, but {enc}. K_Enc is made with the counter 1.{dates_were}")
    if enc_right:
        return Result(False, "K_Enc is right, but K_MAC is wrong", f"{enc}, but {mac}. K_MAC is made with the counter 2.{dates_were}")
    return Result(False, "Both keys are wrong", f"{mac}, and {enc}. Return K_Enc first and then K_MAC.{dates_were}")


def _receive(value):
    """Turn a value from your program into the form in which the page receives it."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        return [_receive(item) for item in value]
    return value


def _receive_call(arguments):
    """As on the page, one argument arrives as itself, and several arrive as a list."""
    return _receive(arguments[0] if len(arguments) == 1 else arguments)


def _is_key(value):
    return isinstance(value, bytes) and len(value) == KEY_BYTES


def _check_message(value, name):
    if not isinstance(value, bytes) or not 1 <= len(value) <= MESSAGE_LIMIT:
        raise ValueError(f'{name} must be 1 to {MESSAGE_LIMIT} bytes, for example info["e_ifd"].')


class Game:
    """One fresh game. Your program receives its methods as `oracle`, all except finish()."""

    def __init__(self, exercise, document=None, recorded=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._document = document or new_document()
        self._recorded = recorded or record_session(self._document)
        self._calls = 0

    def _count_call(self):
        self._calls += 1
        if self._calls > CALL_LIMIT:
            raise RuntimeError(f"This game allows at most {CALL_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """info(): what you know about the document, and the recorded message."""
        self._count_call()
        if _receive_call(arguments) not in (None, []):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        number, birth, expiry = self._document
        return {
            "document_number": number,
            "birth_year": 1900 + int(birth[:2]),
            "expiry_year": 2000 + int(expiry[:2]),
            "expiry_month": int(expiry[2:4]),
            "rnd_ic": self._recorded.rnd_ic,
            "e_ifd": self._recorded.e_ifd,
            "m_ifd": self._recorded.m_ifd,
        }

    def retail_mac(self, *arguments):
        """retail_mac(keys, message): one 8-byte checksum of the message for each 16-byte key in the list."""
        self._count_call()
        received = _receive_call(arguments)
        if not isinstance(received, list) or len(received) != 2 or not isinstance(received[0], list):
            raise TypeError("oracle.retail_mac needs a list of keys and then the message: oracle.retail_mac(keys, message).")
        keys, message = received
        if not 1 <= len(keys) <= BATCH_LIMIT:
            raise ValueError(f"oracle.retail_mac takes 1 to {BATCH_LIMIT} keys in one call, and you sent {len(keys)}.")
        if not all(map(_is_key, keys)):
            raise ValueError(f"Each key must be {KEY_BYTES} bytes. SHA-1 returns 20 bytes, so keep only the first {KEY_BYTES}.")
        _check_message(message, "The message")
        return des.retail_mac(keys, message)

    def decrypt(self, *arguments):
        """decrypt(key, ciphertext): decrypt with two-key Triple-DES, in CBC mode with an IV of zeros."""
        self._count_call()
        received = _receive_call(arguments)
        if not isinstance(received, list) or len(received) != 2:
            raise TypeError("oracle.decrypt needs one key and then the ciphertext: oracle.decrypt(key, ciphertext).")
        key, ciphertext = received
        if not _is_key(key):
            raise ValueError(f"The key must be {KEY_BYTES} bytes. SHA-1 returns 20 bytes, so keep only the first {KEY_BYTES}.")
        _check_message(ciphertext, "The ciphertext")
        if len(ciphertext) % des.BLOCK:
            raise ValueError(f"The ciphertext must be whole blocks of {des.BLOCK} bytes, and you sent {len(ciphertext)} bytes.")
        return des.decrypt(key, ciphertext)

    def finish(self, answer):
        """Check the answer of your program. run_game.py calls this after your program has ended."""
        answer = _receive(answer)
        if not isinstance(answer, bytes):
            raise TypeError(f"recover(oracle) must return {ANSWER_BYTES} bytes: K_Enc and then K_MAC, for example return k_enc + k_mac.")
        if len(answer) != ANSWER_BYTES:
            raise ValueError(
                f"recover(oracle) must return {ANSWER_BYTES} bytes, K_Enc ({KEY_BYTES} bytes) and then K_MAC ({KEY_BYTES} bytes), "
                f"and you returned {len(answer)}."
            )
        return judge(answer, self._document, self._recorded)


def create_game(exercise):
    return Game(exercise)
