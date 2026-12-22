import calendar


def dates(year, months):
    """Every date of these months, written YYMMDD as on the document."""
    return [f"{year % 100:02}{month:02}{day:02}"
            for month in months for day in range(1, calendar.monthrange(year, month)[1] + 1)]


def recover(oracle) -> bytes:
    info = oracle.info()
    print("document number:", info["document_number"])
    print("born in:        ", info["birth_year"])
    print("expires in:     ", info["expiry_year"], "month", info["expiry_month"])
    print("RND.IC:", info["rnd_ic"].hex())
    print("E_IFD: ", info["e_ifd"].hex())
    print("M_IFD: ", info["m_ifd"].hex())

    births = dates(info["birth_year"], range(1, 13))
    expiries = dates(info["expiry_year"], [info["expiry_month"]])
    print(len(births), "possible dates of birth, from", births[0], "to", births[-1])
    print(len(expiries), "possible dates of expiry, from", expiries[0], "to", expiries[-1])

    # TODO: find the two dates that belong to this recording, and make K_Enc and K_MAC from them.
    # The tab "From Print to Keys" shows every step from the printed data to the two keys.
    # Check your steps with the example on that tab: L898902C<, 690806 and 940623 must give
    # the key seed 239AB9CB282DAF66231DC5A4DF6BFBAE.
    k_enc = bytes(16)
    k_mac = bytes(16)

    # For now both keys are zeros, so this wins no games.
    return k_enc + k_mac
