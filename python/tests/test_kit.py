"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import secrets
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import des  # noqa: E402

unhex = bytes.fromhex
FIXTURE = json.loads((ROOT / "fixtures" / "bac-session.json").read_text(encoding="utf-8"))
GAME = FIXTURE["game"]


def document_of(row):
    return oracle.Document(row["document_number"], row["date_of_birth"], row["date_of_expiry"])


def recorded_of(row):
    return oracle.Recorded(unhex(row["rnd_ic"]), unhex(row["e_ifd"]), unhex(row["m_ifd"]))


DOCUMENT, RECORDED = document_of(GAME), recorded_of(GAME)
K_ENC, K_MAC = unhex(GAME["k_enc"]), unhex(GAME["k_mac"])


def fixed_game():
    return oracle.Game("bac-session", DOCUMENT, RECORDED)


def decode(value):
    """The fixture writes bytes as {"hex": "..."} and a long list as {"times": n, "item": x}."""
    if isinstance(value, list):
        return [decode(item) for item in value]
    if not isinstance(value, dict):
        return value
    if "hex" in value:
        return unhex(value["hex"])
    if "times" in value:
        return [decode(value["item"])] * value["times"]
    return {key: decode(item) for key, item in value.items()}


def program(name, old="", new=""):
    """Load a program of the kit. With `old` and `new`, change it first, as the control does."""
    path = ROOT / name
    if not old:
        return run_game.load_program(path)()
    source = path.read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    space = {}
    exec(source.replace(old, new), space)
    return space["recover"]


def play(recover, fixed=False):
    """Play one game without showing what the program prints."""
    with contextlib.redirect_stdout(io.StringIO()):
        if not fixed:
            return run_game.play(recover, "bac-session")
        with mock.patch.object(oracle, "create_game", return_value=fixed_game()):
            return run_game.play(recover, "bac-session")


class DesTests(unittest.TestCase):
    def test_the_outside_values_are_reproduced(self):
        for row in FIXTURE["tdes"]:
            key, plaintext, ciphertext = (unhex(row[name]) for name in ("key", "plaintext", "ciphertext"))
            self.assertEqual(des.encrypt(key, plaintext), ciphertext)
            self.assertEqual(des.decrypt(key, ciphertext), plaintext)
        for row in FIXTURE["retail_mac"]:
            self.assertEqual(des.retail_mac([unhex(row["key"])], unhex(row["message"]))[0].hex(), row["mac"], row["source"])

    def test_many_keys_at_once_give_the_same_checksums_as_one_at_a_time(self):
        keys = [secrets.token_bytes(16) for _ in range(20)] + [bytes(16), b"\xff" * 16, K_MAC]
        self.assertEqual(des.retail_mac(keys, RECORDED.e_ifd), [des.retail_mac([key], RECORDED.e_ifd)[0] for key in keys])

    def test_every_number_of_blocks_can_be_encrypted_and_decrypted(self):
        for blocks in range(1, 9):
            text = secrets.token_bytes(8 * blocks)
            self.assertEqual(des.decrypt(K_ENC, des.encrypt(K_ENC, text)), text)


class GameTests(unittest.TestCase):
    def test_the_limits_are_those_of_the_page(self):
        limits = (oracle.CALL_LIMIT, oracle.BATCH_LIMIT, oracle.KEY_BYTES, oracle.MESSAGE_LIMIT, oracle.ANSWER_BYTES)
        self.assertEqual(limits, (256, 1000, 16, 64, 32))
        years = (oracle.BIRTH_YEARS[0], oracle.BIRTH_YEARS[-1], oracle.EXPIRY_YEARS[0], oracle.EXPIRY_YEARS[-1])
        self.assertEqual(years, (1950, 1999, 2027, 2036))

    def test_the_keys_and_the_message_are_made_as_outside(self):
        for row in FIXTURE["check_digits"]:
            self.assertEqual(oracle.check_digit(row["field"]), str(row["digit"]), row["field"])
        for row in (FIXTURE["icao"], GAME):
            document = document_of(row)
            self.assertEqual(oracle.mrz_information(document), row["mrz_information"])
            keys = [key.hex() for key in oracle.document_keys(document)]
            self.assertEqual(keys, [row["k_enc_without_parity"], row["k_mac_without_parity"]])
            recorded = oracle.record_session(document, *(unhex(row[name]) for name in ("rnd_ic", "rnd_ifd", "k_ifd")))
            self.assertEqual(recorded, recorded_of(row))

    def test_info_gives_the_known_facts_and_the_recorded_message(self):
        self.assertEqual(fixed_game().info(), {
            "document_number": "SPEC40718", "birth_year": 1988, "expiry_year": 2031, "expiry_month": 6,
            "rnd_ic": RECORDED.rnd_ic, "e_ifd": RECORDED.e_ifd, "m_ifd": RECORDED.m_ifd,
        })

    def test_the_win_rule_gives_the_outside_verdicts(self):
        for row in FIXTURE["verdicts"]:
            answer = unhex(row["answer"])
            self.assertEqual(oracle.message_opens(answer[:16], RECORDED), row["k_enc_opens_e_ifd"], row["case"])
            self.assertEqual(oracle.mac_matches(answer[16:], RECORDED), row["k_mac_gives_m_ifd"], row["case"])
            result = fixed_game().finish(answer)
            self.assertEqual((result.title, result.won), (row["title"], row["title"] == "Document keys recovered"), row["case"])

    def test_all_eight_bytes_are_compared(self):
        for index in range(8):
            other = bytes(1 if place == index else 0 for place in range(8))
            changed = {name: bytes(a ^ b for a, b in zip(getattr(RECORDED, name), other)) for name in ("rnd_ic", "m_ifd")}
            self.assertFalse(oracle.message_opens(K_ENC, RECORDED._replace(rnd_ic=changed["rnd_ic"])))
            self.assertFalse(oracle.mac_matches(K_MAC, RECORDED._replace(m_ifd=changed["m_ifd"])))

    def test_the_result_says_in_plain_words_what_happened(self):
        dates = " The date of birth was 880229 and the date of expiry was 310630 (YYMMDD)."
        for answer, title, detail in (
            (K_ENC + K_MAC, "Document keys recovered",
             "K_MAC gives the recorded checksum M_IFD, and K_Enc decrypts E_IFD to a message that contains RND.IC."),
            (K_MAC + K_MAC, "K_MAC is right, but K_Enc is wrong",
             "K_MAC gives the recorded checksum M_IFD, but K_Enc does not decrypt E_IFD to a message that contains RND.IC. K_Enc is made with the counter 1."),
            (K_ENC + K_ENC, "K_Enc is right, but K_MAC is wrong",
             "K_Enc decrypts E_IFD to a message that contains RND.IC, but K_MAC does not give the recorded checksum M_IFD. K_MAC is made with the counter 2."),
            (K_MAC + K_ENC, "Both keys are wrong",
             "K_MAC does not give the recorded checksum M_IFD, and K_Enc does not decrypt E_IFD to a message that contains RND.IC. Return K_Enc first and then K_MAC."),
        ):
            result = oracle.judge(answer, DOCUMENT, RECORDED)
            self.assertEqual((result.title, result.detail), (title, detail + dates))

    def test_every_game_has_a_new_document_and_a_new_message(self):
        # The rarest value here, day 31, has a chance of 7 in 365. 3,000 documents miss it with a chance below 10**-24.
        documents = [oracle.new_document() for _ in range(3000)]
        for document in documents:
            self.assertRegex(document.number, r"\ASPEC[0-9]{5}\Z")
        for place in range(4, 9):
            self.assertEqual({document.number[place] for document in documents}, set("0123456789"))
        self.assertEqual({int(document.birth[:2]) for document in documents}, set(range(50, 100)))
        self.assertEqual({int(document.expiry[:2]) for document in documents}, set(range(27, 37)))
        for name in ("birth", "expiry"):
            self.assertEqual({int(getattr(document, name)[2:4]) for document in documents}, set(range(1, 13)))
            self.assertEqual({int(getattr(document, name)[4:]) for document in documents}, set(range(1, 32)))
        # A game that you start uses such a new document, and records a new message for it.
        games = [oracle.create_game("bac-session").info() for _ in range(8)]
        self.assertGreater(len({game["document_number"] for game in games}), 5)
        for name in ("rnd_ic", "e_ifd", "m_ifd"):
            self.assertEqual(len({game[name] for game in games}), 8, name)
        messages = [oracle.record_session(DOCUMENT) for _ in range(8)]
        texts = [des.decrypt(K_ENC, message.e_ifd) for message in messages]
        for part in (slice(0, 8), slice(8, 16), slice(16, 32)):
            self.assertEqual(len({text[part] for text in texts}), 8)


class SameAsThePageTests(unittest.TestCase):
    """What your program can do is the same here and on the page."""

    def test_unusual_answers_are_refused_as_on_the_page(self):
        for row in FIXTURE["rules"]["answers"]:
            with self.subTest(row["case"]), self.assertRaises((TypeError, ValueError)) as caught:
                play(lambda _, answer=decode(row["answer"]): answer, fixed=True)
            self.assertIn(row["refused"], str(caught.exception))

    def test_unusual_calls_are_decided_by_the_table_of_the_page(self):
        for row in FIXTURE["rules"]["calls"]:
            arguments = decode(row["arguments"])
            with self.subTest(row["method"], arguments=str(arguments)[:120]):
                method = getattr(fixed_game(), row["method"])
                if row["refused"] is None:
                    self.assertIsNotNone(method(*arguments))
                else:
                    with self.assertRaises((TypeError, ValueError)) as caught:
                        method(*arguments)
                    self.assertIn(row["refused"], str(caught.exception))

    def test_every_kind_of_bytes_and_of_list_is_accepted(self):
        def other_types(api):
            message = bytearray(api.info()["e_ifd"])
            checksum = api.retail_mac((memoryview(K_MAC), bytearray(K_ENC)), message)[0]
            assert checksum == api.info()["m_ifd"]
            assert api.decrypt(bytearray(K_ENC), memoryview(message))[8:16] == api.info()["rnd_ic"]
            return bytearray(K_ENC + K_MAC)

        self.assertTrue(play(other_types, fixed=True).won)

    def test_a_program_gets_the_three_calls_and_cannot_hide_a_broken_rule(self):
        def looks_inside(api):
            self.assertEqual([name for name in dir(api) if not name.startswith("_")], ["decrypt", "info", "retail_mac"])
            self.assertFalse(any(hasattr(api, name) for name in ("finish", "_document", "_recorded")))
            api.info().clear()  # a copy, so the game stays complete
            self.assertEqual(len(api.info()), 7)
            return K_ENC + K_MAC

        def hides_an_error(api):
            with contextlib.suppress(ValueError):
                api.retail_mac([], bytes(8))
            return K_ENC + K_MAC

        self.assertTrue(play(looks_inside, fixed=True).won)
        with self.assertRaisesRegex(ValueError, "you sent 0"):
            play(hides_an_error, fixed=True)

    def test_a_game_allows_256_calls_all_helpers_together(self):
        game = fixed_game()
        for _ in range(85):
            game.info(), game.retail_mac([K_MAC], bytes(1)), game.decrypt(K_ENC, bytes(8))
        game.info()
        for method, arguments in ((game.info, ()), (game.retail_mac, ([K_MAC], bytes(8))), (game.decrypt, (K_ENC, bytes(8)))):
            with self.assertRaisesRegex(RuntimeError, "at most 256 calls"):
                method(*arguments)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_does_not(self):
        for fixed in (True, False, False):
            self.assertTrue(play(program("solutions/bac_session.py"), fixed).won)
            # The control is the same program without the check digits. It hashes 21 characters instead of 24.
            result = play(program("solutions/bac_session.py", "return field + str(total % 10)", "return field"), fixed)
            self.assertEqual((result.won, result.title), (False, "Both keys are wrong"))

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "bac-session: 2/2 wins"), ("starters", "bac-session: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "bac_session.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
