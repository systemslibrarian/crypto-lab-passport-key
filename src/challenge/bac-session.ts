/**
 * Challenge game: recover the two document keys from one recorded Basic Access Control message.
 *
 * Every game invents a new specimen document and lets a reader and a chip run the lab's own
 * handshake once. The student's program gets the recorded message and everything that is known
 * about the document except the day and month of birth and the day of expiry. The key derivation,
 * the handshake, the checksum and the decryption are the lab's own code. Nothing here re-implements them.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  NONCE_BYTES,
  record,
  runHandshake,
  type Recording,
} from '../bac/bac';
import { bytesEqual, toHex } from '../bac/bytes';
import { BLOCK_BYTES, cbcDecrypt, tripleDesKey } from '../bac/des';
import { keysFromPrintedData } from '../bac/kdf';
import type { PrintedData } from '../bac/mrz';
import { retailMac } from '../bac/retailmac';
import { datesInYear } from '../bac/search';

/** Calls to info(), retail_mac() and decrypt() together. None of them asks the chip anything. */
export const CALL_LIMIT = 256;
/** Keys in one call of retail_mac(). */
export const BATCH_LIMIT = 1000;
export const KEY_BYTES = 16;
/** The longest message or ciphertext that the two helpers take. The recorded one has 32 bytes. */
export const MESSAGE_LIMIT = 64;
/** The answer: K_Enc, then K_MAC. */
export const ANSWER_BYTES = 2 * KEY_BYTES;

export const BIRTH_YEARS = { first: 1950, last: 1999 } as const;
export const EXPIRY_YEARS = { first: 2027, last: 2036 } as const;
/** Every document number starts with these letters, so nobody can take it for a real one. */
export const SPECIMEN_MARK = 'SPEC';
/** The smallest and the largest number of date pairs that one game leaves open. */
export const CANDIDATES = { fewest: 365 * 28, most: 366 * 31 } as const;

/** What someone knows about the document before the attack starts. */
export interface KnownFacts {
  readonly documentNumber: string;
  readonly birthYear: number;
  readonly expiryYear: number;
  /** 1 for January to 12 for December. */
  readonly expiryMonth: number;
}

/** The recorded message, and the chip's challenge, which was sent in the clear before it. */
export interface RecordedMessage extends Recording {
  readonly rndIc: Uint8Array;
}

export interface KeyCheck {
  /** K_MAC gives the recorded checksum M_IFD. */
  readonly macMatches: boolean;
  /** K_Enc decrypts E_IFD to a message that contains RND.IC in its place. */
  readonly messageOpens: boolean;
  readonly won: boolean;
}

/** A whole number from 0 to size - 1. Every value is equally likely (size is at most 65,536). */
function randomIndex(size: number): number {
  const usable = 65_536 - (65_536 % size);
  for (;;) {
    const value = crypto.getRandomValues(new Uint16Array(1))[0]!;
    if (value < usable) return value % size;
  }
}

const pick = <T>(items: readonly T[]): T => items[randomIndex(items.length)]!;
const yearBetween = (years: { readonly first: number; readonly last: number }): number =>
  years.first + randomIndex(years.last - years.first + 1);

/** Every date of one month as YYMMDD. The lab's own calendar decides about 29 February. */
const datesInMonth = (year: number, month: number): string[] =>
  datesInYear(year % 100).filter((date) => Number(date.slice(2, 4)) === month);

/** A new invented document. The three fields are what the machine-readable zone gives to the key. */
export function randomSpecimen(): PrintedData {
  const digits = Array.from({ length: 5 }, () => randomIndex(10)).join('');
  return {
    documentNumber: `${SPECIMEN_MARK}${digits}`,
    dateOfBirth: pick(datesInYear(yearBetween(BIRTH_YEARS) % 100)),
    dateOfExpiry: pick(datesInMonth(yearBetween(EXPIRY_YEARS), 1 + randomIndex(12))),
  };
}

/** Everything except the day and month of birth and the day of expiry. */
export function knownFacts(document: PrintedData): KnownFacts {
  return {
    documentNumber: document.documentNumber,
    birthYear: 1900 + Number(document.dateOfBirth.slice(0, 2)),
    expiryYear: 2000 + Number(document.dateOfExpiry.slice(0, 2)),
    expiryMonth: Number(document.dateOfExpiry.slice(2, 4)),
  };
}

/** How many pairs of dates fit the known facts. */
export function candidateCount(facts: KnownFacts): number {
  return datesInYear(facts.birthYear % 100).length * datesInMonth(facts.expiryYear, facts.expiryMonth).length;
}

/** The two win conditions. Each one is tested on its own, with the lab's own checksum and cipher. */
export function checkKeys(kEnc: Uint8Array, kMac: Uint8Array, recorded: RecordedMessage): KeyCheck {
  const macMatches = bytesEqual(retailMac(kMac, recorded.eIfd), recorded.mIfd);
  // S = RND.IFD ‖ RND.IC ‖ K.IFD, so the chip's challenge is the second part of the decrypted message.
  const opened = cbcDecrypt(tripleDesKey(kEnc), recorded.eIfd);
  const messageOpens = bytesEqual(opened.slice(NONCE_BYTES, 2 * NONCE_BYTES), recorded.rndIc);
  return { macMatches, messageOpens, won: macMatches && messageOpens };
}

/** Say in plain words what happened. */
export function explainKeys(check: KeyCheck, document: PrintedData): { readonly title: string; readonly detail: string } {
  const dates = ` The date of birth was ${document.dateOfBirth} and the date of expiry was ${document.dateOfExpiry} (YYMMDD).`;
  const mac = check.macMatches
    ? 'K_MAC gives the recorded checksum M_IFD'
    : 'K_MAC does not give the recorded checksum M_IFD';
  const enc = check.messageOpens
    ? 'K_Enc decrypts E_IFD to a message that contains RND.IC'
    : 'K_Enc does not decrypt E_IFD to a message that contains RND.IC';
  if (check.won) return { title: 'Document keys recovered', detail: `${mac}, and ${enc}.${dates}` };
  if (check.macMatches) {
    return { title: 'K_MAC is right, but K_Enc is wrong', detail: `${mac}, but ${enc}. K_Enc is made with the counter 1.${dates}` };
  }
  if (check.messageOpens) {
    return { title: 'K_Enc is right, but K_MAC is wrong', detail: `${enc}, but ${mac}. K_MAC is made with the counter 2.${dates}` };
  }
  return { title: 'Both keys are wrong', detail: `${mac}, and ${enc}. Return K_Enc first and then K_MAC.${dates}` };
}

function readMessage(value: unknown, name: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length < 1 || value.length > MESSAGE_LIMIT) {
    throw new Error(`${name} must be 1 to ${MESSAGE_LIMIT} bytes, for example info["e_ifd"].`);
  }
  return value;
}

const isKey = (value: unknown): value is Uint8Array => value instanceof Uint8Array && value.length === KEY_BYTES;

function readRetailMac(argument: unknown): { readonly keys: readonly Uint8Array[]; readonly message: Uint8Array } {
  if (!Array.isArray(argument) || argument.length !== 2 || !Array.isArray(argument[0])) {
    throw new Error('oracle.retail_mac needs a list of keys and then the message: oracle.retail_mac(keys, message).');
  }
  const [keys, message] = argument as [unknown[], unknown];
  if (keys.length < 1 || keys.length > BATCH_LIMIT) {
    throw new Error(`oracle.retail_mac takes 1 to ${BATCH_LIMIT} keys in one call, and you sent ${keys.length}.`);
  }
  if (!keys.every(isKey)) {
    throw new Error(`Each key must be ${KEY_BYTES} bytes. SHA-1 returns 20 bytes, so keep only the first ${KEY_BYTES}.`);
  }
  return { keys, message: readMessage(message, 'The message') };
}

function readDecrypt(argument: unknown): { readonly key: Uint8Array; readonly ciphertext: Uint8Array } {
  if (!Array.isArray(argument) || argument.length !== 2) {
    throw new Error('oracle.decrypt needs one key and then the ciphertext: oracle.decrypt(key, ciphertext).');
  }
  const [key, value] = argument as [unknown, unknown];
  if (!isKey(key)) {
    throw new Error(`The key must be ${KEY_BYTES} bytes. SHA-1 returns 20 bytes, so keep only the first ${KEY_BYTES}.`);
  }
  const ciphertext = readMessage(value, 'The ciphertext');
  if (ciphertext.length % BLOCK_BYTES !== 0) {
    throw new Error(`The ciphertext must be whole blocks of ${BLOCK_BYTES} bytes, and you sent ${ciphertext.length} bytes.`);
  }
  return { key, ciphertext };
}

function readAnswer(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error(`recover(oracle) must return ${ANSWER_BYTES} bytes: K_Enc and then K_MAC, for example return k_enc + k_mac.`);
  }
  if (raw.length !== ANSWER_BYTES) {
    throw new Error(`recover(oracle) must return ${ANSWER_BYTES} bytes, K_Enc (${KEY_BYTES} bytes) and then K_MAC (${KEY_BYTES} bytes), and you returned ${raw.length}.`);
  }
  return raw;
}

export interface BacSessionOptions {
  /** Fixed values for tests. Real games always make new random ones. */
  readonly document?: PrintedData;
  readonly handshake?: Parameters<typeof runHandshake>[1];
}

/** One fresh game for the browser Challenge. */
export function createBacSessionChallenge(options: BacSessionOptions = {}): StudentGame<Uint8Array> {
  const document = options.document ?? randomSpecimen();
  const facts = knownFacts(document);
  const derived = keysFromPrintedData(document);
  const session = runHandshake(derived.keys, options.handshake);
  const recorded: RecordedMessage = { ...record(session), rndIc: session.challenge.rndIc };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: CALL_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return {
            document_number: facts.documentNumber,
            birth_year: facts.birthYear,
            expiry_year: facts.expiryYear,
            expiry_month: facts.expiryMonth,
            // Copies, so that nobody can change the message on which the answer is judged.
            rnd_ic: recorded.rndIc.slice(),
            e_ifd: recorded.eIfd.slice(),
            m_ifd: recorded.mIfd.slice(),
          };
        },
      },
      retail_mac: {
        counted: false,
        run(argument: unknown): WireValue {
          const { keys, message } = readRetailMac(argument);
          return keys.map((key) => retailMac(key, message));
        },
      },
      decrypt: {
        counted: false,
        run(argument: unknown): WireValue {
          const { key, ciphertext } = readDecrypt(argument);
          return cbcDecrypt(tripleDesKey(key), ciphertext);
        },
      },
    },
    parseResult: readAnswer,
    judge(answer): KitJudgement {
      const kEnc = answer.slice(0, KEY_BYTES);
      const kMac = answer.slice(KEY_BYTES);
      const check = checkKeys(kEnc, kMac, recorded);
      return {
        won: check.won,
        ...explainKeys(check, document),
        record: {
          mrz_information: derived.info.value,
          candidates: candidateCount(facts),
          k_enc: toHex(derived.keys.enc.key),
          k_mac: toHex(derived.keys.mac.key),
          returned_k_enc: toHex(kEnc),
          returned_k_mac: toHex(kMac),
          k_mac_gives_m_ifd: check.macMatches,
          k_enc_opens_e_ifd: check.messageOpens,
          decrypted_e_ifd: toHex(cbcDecrypt(tripleDesKey(kEnc), recorded.eIfd)),
        },
      };
    },
  });
}
