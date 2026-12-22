import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { fromHex, toHex } from '../bac/bytes';
import { cbcEncrypt, tripleDesKey } from '../bac/des';
import { NAMED_SPACES } from '../bac/entropy';
import { keysFromPrintedData } from '../bac/kdf';
import { checkDigit } from '../bac/mrz';
import { datesInYear } from '../bac/search';
import {
  ANSWER_BYTES,
  BATCH_LIMIT,
  BIRTH_YEARS,
  CALL_LIMIT,
  CANDIDATES,
  EXPIRY_YEARS,
  KEY_BYTES,
  MESSAGE_LIMIT,
  candidateCount,
  checkKeys,
  createBacSessionChallenge,
  explainKeys,
  knownFacts,
  randomSpecimen,
  type RecordedMessage,
} from './bac-session';

/* The fixture was made with OpenSSL and Python's hashlib, not with this lab. The Python kit reads the same file. */
interface Session {
  document_number: string; date_of_birth: string; date_of_expiry: string; mrz_information: string;
  k_seed: string; k_enc: string; k_mac: string; k_enc_without_parity: string; k_mac_without_parity: string;
  rnd_ic: string; rnd_ifd: string; k_ifd: string; e_ifd: string; m_ifd: string;
}
const FIXTURE = JSON.parse(readFileSync(new URL('../../python/fixtures/bac-session.json', import.meta.url), 'utf8')) as {
  tdes: { key: string; plaintext: string; ciphertext: string }[];
  check_digits: { field: string; digit: number }[];
  icao: Session;
  game: Session & { birth_year: number; expiry_year: number; expiry_month: number; candidates: number };
  retail_mac: { source: string; key: string; message: string; mac: string }[];
  verdicts: { case: string; answer: string; k_mac_gives_m_ifd: boolean; k_enc_opens_e_ifd: boolean; decrypted_e_ifd: string; title: string }[];
  rules: {
    answers: { case: string; answer: unknown; refused: string }[];
    calls: { method: string; arguments: unknown[]; refused: string | null }[];
  };
};
const GAME = FIXTURE.game;
const DOCUMENT = { documentNumber: GAME.document_number, dateOfBirth: GAME.date_of_birth, dateOfExpiry: GAME.date_of_expiry };
const RECORDED: RecordedMessage = { rndIc: fromHex(GAME.rnd_ic), eIfd: fromHex(GAME.e_ifd), mIfd: fromHex(GAME.m_ifd) };
const K_ENC = fromHex(GAME.k_enc);
const K_MAC = fromHex(GAME.k_mac);

const lower = (bytes: Uint8Array): string => toHex(bytes).toLowerCase();
const join = (...parts: Uint8Array[]): Uint8Array => Uint8Array.from(parts.flatMap((part) => [...part]));

/** The fixture writes bytes as {"hex": "..."} and a long list as {"times": n, "item": x}. */
function decode(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(decode);
  if (value === null || typeof value !== 'object') return value;
  const entry = value as Record<string, unknown>;
  if (typeof entry.hex === 'string') return fromHex(entry.hex);
  if (typeof entry.times === 'number') return Array.from({ length: entry.times }, () => decode(entry.item));
  return Object.fromEntries(Object.entries(entry).map(([key, item]) => [key, decode(item)]));
}

/** As the page sends a call: nothing arrives as [], one argument as itself, several as a list. */
const sent = (list: readonly unknown[]): unknown => (list.length === 1 ? list[0] : list);
const call = (game: StudentGame<Uint8Array>, method: string, ...list: unknown[]): Promise<unknown> =>
  game.oracles[method]!(sent(list));

const fixedGame = (): StudentGame<Uint8Array> => createBacSessionChallenge({
  document: DOCUMENT,
  handshake: { rndIc: fromHex(GAME.rnd_ic), rndIfd: fromHex(GAME.rnd_ifd), kIfd: fromHex(GAME.k_ifd) },
});

interface Info {
  document_number: string; birth_year: number; expiry_year: number; expiry_month: number;
  rnd_ic: Uint8Array; e_ifd: Uint8Array; m_ifd: Uint8Array;
}
const infoOf = async (game: StudentGame<Uint8Array>): Promise<Info> => (await call(game, 'info')) as Info;
const answer = async (game: StudentGame<Uint8Array>, raw: unknown): Promise<StudentOutcome> =>
  game.finish(game.parseResult(raw));

const sha1First16 = (...parts: (Uint8Array | string)[]): Uint8Array => {
  const hash = createHash('sha1');
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest().subarray(0, 16));
};
const documentKey = (seed: Uint8Array, counter: number): Uint8Array =>
  sha1First16(seed, Uint8Array.of(0, 0, 0, counter));

/** The worked solution in TypeScript. The control is the same program without the check digits. */
async function recover(game: StudentGame<Uint8Array>, withCheckDigits = true): Promise<Uint8Array> {
  const info = await infoOf(game);
  const field = (text: string): string => (withCheckDigits ? `${text}${checkDigit(text)}` : text);
  const month = String(info.expiry_month).padStart(2, '0');
  const expiries = datesInYear(info.expiry_year % 100).filter((date) => date.slice(2, 4) === month);
  const seeds = datesInYear(info.birth_year % 100).flatMap((birth) =>
    expiries.map((expiry) => sha1First16(field(info.document_number) + field(birth) + field(expiry))));
  for (let start = 0; start < seeds.length; start += BATCH_LIMIT) {
    const group = seeds.slice(start, start + BATCH_LIMIT);
    const checksums = (await call(game, 'retail_mac', group.map((seed) => documentKey(seed, 2)), info.e_ifd)) as Uint8Array[];
    const found = checksums.findIndex((checksum) => toHex(checksum) === toHex(info.m_ifd));
    if (found >= 0) return join(documentKey(group[found]!, 1), documentKey(group[found]!, 2));
  }
  return new Uint8Array(ANSWER_BYTES);
}

afterEach(() => { vi.restoreAllMocks(); });

describe('the contract of the game', () => {
  it('has the limits that the page and the kit state', () => {
    expect([CALL_LIMIT, BATCH_LIMIT, KEY_BYTES, MESSAGE_LIMIT, ANSWER_BYTES]).toEqual([256, 1000, 16, 64, 32]);
    expect([BIRTH_YEARS.first, BIRTH_YEARS.last, EXPIRY_YEARS.first, EXPIRY_YEARS.last]).toEqual([1950, 1999, 2027, 2036]);
  });

  it('info() gives the known facts and the recorded message, and nothing else', async () => {
    expect(await infoOf(fixedGame())).toEqual({
      document_number: GAME.document_number,
      birth_year: GAME.birth_year,
      expiry_year: GAME.expiry_year,
      expiry_month: GAME.expiry_month,
      rnd_ic: RECORDED.rndIc,
      e_ifd: RECORDED.eIfd,
      m_ifd: RECORDED.mIfd,
    });
  });

  it('leaves 10,220 to 11,346 pairs of dates open, far fewer than any row of exhibit 4', () => {
    expect(candidateCount(knownFacts(DOCUMENT))).toBe(GAME.candidates);
    const count = (birthYear: number, expiryYear: number, expiryMonth: number): number =>
      candidateCount({ documentNumber: 'SPEC00000', birthYear, expiryYear, expiryMonth });
    expect(count(1999, 2027, 2)).toBe(365 * 28);
    expect(count(1996, 2028, 2)).toBe(366 * 29);
    expect(count(1996, 2036, 12)).toBe(366 * 31);
    expect(CANDIDATES).toEqual({ fewest: 10_220, most: 11_346 });
    expect(Math.min(...NAMED_SPACES.map((space) => Number(space.expectedCount)))).toBe(133_590);
    // The page says "more than 10 million million" about ICAO's formula for an unknown number of nine digits.
    const icao = NAMED_SPACES.find((space) => space.id === 'numeric-wide')!.expectedCount;
    expect(icao / BigInt(CANDIDATES.most)).toBeGreaterThan(10n ** 13n);
  });
});

describe('the values that were computed outside the lab', () => {
  it('the lab derives the same keys and records the same message', async () => {
    for (const session of [FIXTURE.icao, GAME]) {
      const document = { documentNumber: session.document_number, dateOfBirth: session.date_of_birth, dateOfExpiry: session.date_of_expiry };
      const { info, keys } = keysFromPrintedData(document);
      expect(info.value).toBe(session.mrz_information);
      expect([keys.kSeed, keys.enc.key, keys.mac.key, keys.enc.beforeParity, keys.mac.beforeParity].map(lower)).toEqual([
        session.k_seed, session.k_enc, session.k_mac, session.k_enc_without_parity, session.k_mac_without_parity,
      ]);
      const game = createBacSessionChallenge({
        document,
        handshake: { rndIc: fromHex(session.rnd_ic), rndIfd: fromHex(session.rnd_ifd), kIfd: fromHex(session.k_ifd) },
      });
      const recorded = await infoOf(game);
      expect([recorded.rnd_ic, recorded.e_ifd, recorded.m_ifd].map(lower)).toEqual([session.rnd_ic, session.e_ifd, session.m_ifd]);
      const opened = (await call(game, 'decrypt', fromHex(session.k_enc), recorded.e_ifd)) as Uint8Array;
      expect(lower(opened)).toBe(session.rnd_ifd + session.rnd_ic + session.k_ifd);
      expect((await answer(game, fromHex(session.k_enc + session.k_mac))).won).toBe(true);
    }
  });

  it('check digits, Triple-DES and the retail MAC agree', async () => {
    for (const { field, digit } of FIXTURE.check_digits) expect(checkDigit(field), field).toBe(digit);
    const game = fixedGame();
    for (const row of FIXTURE.tdes) {
      expect(lower(cbcEncrypt(tripleDesKey(fromHex(row.key)), fromHex(row.plaintext)))).toBe(row.ciphertext);
      expect(lower((await call(game, 'decrypt', fromHex(row.key), fromHex(row.ciphertext))) as Uint8Array)).toBe(row.plaintext);
    }
    for (const row of FIXTURE.retail_mac) {
      const checksums = (await call(game, 'retail_mac', [fromHex(row.key)], fromHex(row.message))) as Uint8Array[];
      expect(checksums.map(lower), row.source).toEqual([row.mac]);
    }
    // Several keys in one call give one checksum each, in the same order.
    const several = (await call(game, 'retail_mac', [K_ENC, K_MAC, K_ENC], RECORDED.eIfd)) as Uint8Array[];
    expect(several.map((mac) => lower(mac) === GAME.m_ifd)).toEqual([false, true, false]);
  });
});

describe('the win rule', () => {
  it('needs both keys, and decides 15 answers like the outside computation', async () => {
    expect(FIXTURE.verdicts.length).toBe(15);
    for (const row of FIXTURE.verdicts) {
      const bytes = fromHex(row.answer);
      expect(checkKeys(bytes.slice(0, 16), bytes.slice(16), RECORDED), row.case).toEqual({
        macMatches: row.k_mac_gives_m_ifd,
        messageOpens: row.k_enc_opens_e_ifd,
        won: row.k_mac_gives_m_ifd && row.k_enc_opens_e_ifd,
      });
      const outcome = await answer(fixedGame(), bytes);
      expect([outcome.title, outcome.won], row.case).toEqual([row.title, row.title === 'Document keys recovered']);
      expect(outcome.record, row.case).toMatchObject({ decrypted_e_ifd: toHex(fromHex(row.decrypted_e_ifd)) });
    }
  });

  it('compares all eight bytes of the checksum and of RND.IC', () => {
    for (let index = 0; index < 8; index += 1) {
      const changed = (bytes: Uint8Array): Uint8Array => bytes.map((byte, at) => (at === index ? byte ^ 1 : byte));
      expect(checkKeys(K_ENC, K_MAC, { ...RECORDED, mIfd: changed(RECORDED.mIfd) }))
        .toEqual({ macMatches: false, messageOpens: true, won: false });
      expect(checkKeys(K_ENC, K_MAC, { ...RECORDED, rndIc: changed(RECORDED.rndIc) }))
        .toEqual({ macMatches: true, messageOpens: false, won: false });
    }
  });

  it('says in plain words what happened', () => {
    const dates = ' The date of birth was 880229 and the date of expiry was 310630 (YYMMDD).';
    const say = (macMatches: boolean, messageOpens: boolean) =>
      explainKeys({ macMatches, messageOpens, won: macMatches && messageOpens }, DOCUMENT);
    expect(say(true, true)).toEqual({
      title: 'Document keys recovered',
      detail: `K_MAC gives the recorded checksum M_IFD, and K_Enc decrypts E_IFD to a message that contains RND.IC.${dates}`,
    });
    expect(say(true, false)).toEqual({
      title: 'K_MAC is right, but K_Enc is wrong',
      detail: `K_MAC gives the recorded checksum M_IFD, but K_Enc does not decrypt E_IFD to a message that contains RND.IC. K_Enc is made with the counter 1.${dates}`,
    });
    expect(say(false, true)).toEqual({
      title: 'K_Enc is right, but K_MAC is wrong',
      detail: `K_Enc decrypts E_IFD to a message that contains RND.IC, but K_MAC does not give the recorded checksum M_IFD. K_MAC is made with the counter 2.${dates}`,
    });
    expect(say(false, false)).toEqual({
      title: 'Both keys are wrong',
      detail: `K_MAC does not give the recorded checksum M_IFD, and K_Enc does not decrypt E_IFD to a message that contains RND.IC. Return K_Enc first and then K_MAC.${dates}`,
    });
  });

  it('shows the hidden values after the game', async () => {
    const wrongMac = new Uint8Array(16).fill(1);
    const outcome = await answer(fixedGame(), join(K_ENC, wrongMac));
    expect(outcome.record).toEqual({
      mrz_information: GAME.mrz_information,
      candidates: GAME.candidates,
      k_enc: toHex(K_ENC),
      k_mac: toHex(K_MAC),
      returned_k_enc: toHex(K_ENC),
      returned_k_mac: toHex(wrongMac),
      k_mac_gives_m_ifd: false,
      k_enc_opens_e_ifd: true,
      decrypted_e_ifd: toHex(fromHex(GAME.rnd_ifd + GAME.rnd_ic + GAME.k_ifd)),
    });
  });
});

describe('programs', () => {
  it('the solution wins fresh games', async () => {
    for (let round = 0; round < 3; round += 1) {
      const game = createBacSessionChallenge();
      const outcome = await answer(game, await recover(game));
      expect(outcome.title).toBe('Document keys recovered');
      expect(outcome.won).toBe(true);
    }
  });

  it('the control without check digits finds nothing', async () => {
    for (const game of [createBacSessionChallenge(), fixedGame()]) {
      const returned = await recover(game, false);
      expect(returned).toEqual(new Uint8Array(ANSWER_BYTES));
      const outcome = await answer(game, returned);
      expect([outcome.won, outcome.title]).toEqual([false, 'Both keys are wrong']);
    }
  });
});

describe('fresh random values', () => {
  it('every part of the document changes, and every value is possible', () => {
    // The rarest value here, day 31, has a chance of 7 in 365. 3,000 documents miss it with a chance below 10^-24.
    const documents = Array.from({ length: 3000 }, randomSpecimen);
    const seen = (part: (document: ReturnType<typeof randomSpecimen>) => string): number => new Set(documents.map(part)).size;
    for (const document of documents) expect(document.documentNumber).toMatch(/^SPEC[0-9]{5}$/);
    for (let place = 4; place < 9; place += 1) expect(seen(({ documentNumber }) => documentNumber[place]!), `digit ${place}`).toBe(10);
    const birthYears = [...new Set(documents.map((document) => knownFacts(document).birthYear))].sort();
    expect(birthYears).toEqual(Array.from({ length: 50 }, (_, index) => 1950 + index));
    expect(seen(({ dateOfBirth }) => dateOfBirth.slice(2, 4))).toBe(12);
    expect(seen(({ dateOfBirth }) => dateOfBirth.slice(4))).toBe(31);
    const expiryYears = [...new Set(documents.map((document) => knownFacts(document).expiryYear))].sort();
    expect(expiryYears).toEqual(Array.from({ length: 10 }, (_, index) => 2027 + index));
    expect(seen(({ dateOfExpiry }) => dateOfExpiry.slice(2, 4))).toBe(12);
    expect(seen(({ dateOfExpiry }) => dateOfExpiry.slice(4))).toBe(31);
  });

  it('random numbers that would make some values more likely are thrown away', () => {
    // 65,535 does not fit a whole number of times 10, so it is skipped. The next numbers choose the specimen of the fixture.
    const numbers = [65_535, 4, 0, 7, 1, 8, 38, 59, 4, 5, 29];
    vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => {
      (array as Uint16Array)[0] = numbers.shift()!;
      return array;
    });
    expect(randomSpecimen()).toEqual(DOCUMENT);
    expect(numbers).toEqual([]);
  });

  it('every game has a new document and new random values in the message', async () => {
    const games = await Promise.all(Array.from({ length: 8 }, () => infoOf(createBacSessionChallenge())));
    expect(new Set(games.map((info) => info.document_number)).size).toBeGreaterThan(5);
    for (const part of ['rnd_ic', 'e_ifd', 'm_ifd'] as const) {
      expect(new Set(games.map((info) => toHex(info[part]))).size, part).toBe(8);
    }
    // The same document again: the reader still chooses a new RND.IFD and a new K.IFD.
    const opened = await Promise.all([0, 1].map(async () => {
      const game = createBacSessionChallenge({ document: DOCUMENT });
      return (await call(game, 'decrypt', K_ENC, (await infoOf(game)).e_ifd)) as Uint8Array;
    }));
    for (const [from, to] of [[0, 8], [8, 16], [16, 32]]) {
      expect(toHex(opened[0]!.slice(from, to))).not.toBe(toHex(opened[1]!.slice(from, to)));
    }
  });
});

describe('the rules', () => {
  it('an answer with a wrong type or a wrong length is an error', () => {
    for (const row of FIXTURE.rules.answers) {
      expect(() => fixedGame().parseResult(decode(row.answer)), row.case).toThrow(row.refused);
    }
  });

  it('unusual calls are answered or refused as the table in the fixture says', async () => {
    for (const row of FIXTURE.rules.calls) {
      const name = `${row.method} ${JSON.stringify(row.arguments).slice(0, 160)}`;
      const result = call(fixedGame(), row.method, ...(decode(row.arguments) as unknown[]));
      if (row.refused === null) await expect(result, name).resolves.toBeDefined();
      else await expect(result, name).rejects.toThrow(row.refused);
    }
  });

  it('allows 256 calls in one game, all helpers together', async () => {
    const game = fixedGame();
    for (let round = 0; round < 85; round += 1) {
      await call(game, 'info');
      await call(game, 'retail_mac', [K_MAC], RECORDED.eIfd);
      await call(game, 'decrypt', K_ENC, RECORDED.eIfd);
    }
    await call(game, 'info');
    await expect(call(game, 'info')).rejects.toThrow('at most 256 calls');
  });

  it('a broken rule ends the game, even when the program goes on', async () => {
    const game = fixedGame();
    await expect(call(game, 'retail_mac', [], RECORDED.eIfd)).rejects.toThrow('you sent 0');
    await expect(call(game, 'info')).rejects.toThrow('has ended');
    await expect(answer(game, join(K_ENC, K_MAC))).rejects.toThrow('has ended');
  });

  it('a program cannot change the values of the game', async () => {
    const game = fixedGame();
    const info = await infoOf(game);
    info.e_ifd.fill(0);
    info.m_ifd.fill(0);
    info.rnd_ic.fill(0);
    expect(lower((await infoOf(game)).e_ifd)).toBe(GAME.e_ifd);
    expect((await answer(game, join(K_ENC, K_MAC))).won).toBe(true);
  });
});
