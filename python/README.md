# Passport Key Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-passport-key/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/bac_session.py` and read it. It already lists the possible dates.
2. Run it. It returns two keys of zeros, so it wins no games yet.

   ```sh
   python3 run_game.py starters/bac_session.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

Basic Access Control (BAC) protects the chip in a passport. The chip and a reader make two keys from
data that is printed on the document. You recorded the message in which a reader proves that it knows
these keys. Find the two keys.

Every game invents a new document and a new recording. You know the document number, the year of birth,
and the year and month of expiry. You do not know the day and month of birth or the day of expiry.
That leaves 10,220 to 11,346 pairs of dates.

Return 32 bytes: K_Enc (16 bytes), then K_MAC (16 bytes). You win when both keys are right:

- K_MAC gives the recorded checksum M_IFD.
- K_Enc decrypts E_IFD to a message that contains the chip's challenge RND.IC.

A program that guesses one pair of dates wins about 1 game in 11,000.

## From the printed data to the keys

1. Put a check digit behind the document number, the date of birth and the date of expiry. Dates are
   written YYMMDD. For the check digit, digits count as themselves and A to Z count as 10 to 35.
   Multiply by the weights 7, 3, 1, 7, 3, 1 and so on, add everything, and keep the last digit of the sum.
2. Join the three parts. This text of 24 characters is called MRZ_information.
3. The key seed K_seed is the first 16 bytes of its SHA-1 hash.
4. K_Enc is the first 16 bytes of SHA-1(K_seed followed by the 4 bytes 00 00 00 01).
   K_MAC is the same with 00 00 00 02.

An example to test your code: `L898902C<`, `690806` and `940623` give the text
`L898902C<369080619406236` and the key seed `239AB9CB282DAF66231DC5A4DF6BFBAE`. The sign `<` fills an
empty place and counts as 0.

The page also changes the lowest bit of some key bytes (the parity bits). You can leave them as they
are, because DES ignores them.

## The oracle

| Call | What it does |
| --- | --- |
| `oracle.info()` | returns a dictionary with `"document_number"`, `"birth_year"`, `"expiry_year"`, `"expiry_month"`, `"rnd_ic"`, `"e_ifd"` and `"m_ifd"` |
| `oracle.retail_mac(keys, message)` | takes a list of up to 1,000 keys and returns a list with one 8-byte checksum of the message for each key. It adds the padding itself. |
| `oracle.decrypt(key, ciphertext)` | decrypts with one key: two-key Triple-DES in CBC mode with an IV of zeros, as in the protocol |

Python has SHA-1 in `hashlib`, but it has no DES. That is why the oracle does these two steps for you.
The oracle uses only what you send and gives no hints. You may make 256 calls in one game. Send many
keys in each call: one key in each call is not enough to test every pair of dates. One call takes up to
1,000 keys, so split a longer list into groups.

A call that breaks a rule ends the game as an error, as on the page, even when your program catches
the error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the invented documents, the recording and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: Triple-DES, the checksum and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

All documents here are invented specimens, and every document number starts with `SPEC`. The kit never
uses a network or a card reader. A newer protocol, PACE, replaces BAC. A recording of PACE does not let
anyone test guesses. The kit does not contain PACE. Tab 6 of the page describes it.
