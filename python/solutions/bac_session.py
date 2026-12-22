import calendar
import hashlib


def dates(year, months):
    """Every date of these months, written YYMMDD as on the document."""
    return [f"{year % 100:02}{month:02}{day:02}"
            for month in months for day in range(1, calendar.monthrange(year, month)[1] + 1)]


def with_check_digit(field):
    # Digits count as themselves and A to Z count as 10 to 35. The weights 7, 3, 1 repeat.
    total = sum(int(character, 36) * (7, 3, 1)[place % 3] for place, character in enumerate(field))
    return field + str(total % 10)


def document_key(seed, counter):
    # Counter 1 gives K_Enc and counter 2 gives K_MAC. SHA-1 returns 20 bytes and a key has 16.
    return hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()[:16]


def recover(oracle) -> bytes:
    info = oracle.info()
    number = with_check_digit(info["document_number"])
    births = [with_check_digit(date) for date in dates(info["birth_year"], range(1, 13))]
    expiries = [with_check_digit(date) for date in dates(info["expiry_year"], [info["expiry_month"]])]

    # The keys are made from printed data only, so every pair of dates gives one candidate key seed.
    seeds = [hashlib.sha1((number + birth + expiry).encode()).digest()[:16]
             for birth in births for expiry in expiries]
    print("candidates:", len(seeds))

    # M_IFD is a checksum of E_IFD, made with K_MAC. The right K_MAC gives the same checksum, and a wrong
    # one almost never does: the checksum has 64 bits.
    # So the recording tells you which candidate is right, and nobody sees your guesses.
    # One call takes up to 1,000 keys, so the candidates are sent in groups.
    for start in range(0, len(seeds), 1000):
        group = seeds[start:start + 1000]
        checksums = oracle.retail_mac([document_key(seed, 2) for seed in group], info["e_ifd"])
        if info["m_ifd"] in checksums:
            seed = group[checksums.index(info["m_ifd"])]
            k_enc, k_mac = document_key(seed, 1), document_key(seed, 2)

            # The same seed gives K_Enc, which decrypts the message: RND.IFD, RND.IC, K.IFD.
            message = oracle.decrypt(k_enc, info["e_ifd"])
            print("RND.IC found in the message:", message[8:16] == info["rnd_ic"])
            print("K.IFD, a secret of the reader:", message[16:].hex())
            return k_enc + k_mac

    return bytes(32)  # No candidate matched.
