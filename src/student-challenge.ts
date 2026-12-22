import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/bac_session.py?raw';
import starter from '../python/starters/bac_session.py?raw';
import {
  BATCH_LIMIT,
  CALL_LIMIT,
  CANDIDATES,
  createBacSessionChallenge,
} from './challenge/bac-session';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const number = (value: number): string => value.toLocaleString('en-US');
const LEFT = `${number(CANDIDATES.fewest)} to ${number(CANDIDATES.most)}`;

const API = `def recover(oracle) -> bytes. oracle.info() returns a dictionary with "document_number", "birth_year", "expiry_year", "expiry_month", "rnd_ic", "e_ifd" and "m_ifd". The years and the month are whole numbers, for example 1988 and 6. The last three are bytes. oracle.retail_mac(keys, message) takes a list of up to ${number(BATCH_LIMIT)} keys (split a longer list) and returns a list with one 8-byte checksum of the message for each key. It adds the padding itself. oracle.decrypt(key, ciphertext) decrypts with one key. Every key has 16 bytes.`;

export const bacSession: StudentExercise<Uint8Array> = {
  id: 'passport-bac-session',
  label: 'Find the document keys from one recorded message',
  description:
    'You recorded the message in which a reader proves to the chip that it knows K_Enc and K_MAC. You know a large part of the printed data. Find the rest by testing guesses on the recording, and return the two keys.',
  inputHint: 'Return 32 bytes: K_Enc (16 bytes), then K_MAC (16 bytes). You can set the parity bits or leave them as they are, because DES ignores them.',
  apiHint: API,
  metric: {
    kind: 'recovery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when your K_MAC gives the recorded checksum M_IFD and your K_Enc decrypts E_IFD to a message that contains RND.IC. One guessed pair of dates is right in about 1 game out of 11,000. The result is about this game, in which most of the printed data is known. It does not say how long a search takes for a real document.',
  },
  card: {
    construction:
      'Basic Access Control as in tabs 2 and 3. The document number, the date of birth and the date of expiry, each with its check digit, are hashed with SHA-1. The first 16 bytes of the hash are the key seed, and the key seed gives K_Enc and K_MAC. K_Enc encrypts the message. K_MAC makes its checksum, the retail MAC.',
    game:
      'You know the document number, the year of birth, and the year and month of expiry. You do not know the day and month of birth or the day of expiry. You also have the chip’s challenge RND.IC, the encrypted message E_IFD and its checksum M_IFD. You win when both keys are right: K_MAC gives M_IFD, and K_Enc decrypts E_IFD to a message that contains RND.IC.',
    budget: `Up to ${CALL_LIMIT} calls in one game. The calls give no hints, because the oracle only calculates with the values that you send. More than ${number(10_000)} pairs of dates are possible, so one key in each call is not enough. All keys in one call are too many: one call takes up to ${number(BATCH_LIMIT)} keys, and a much longer list stops the run with the error “Wire array exceeds the length limit”.`,
    predict:
      'Before you run anything, calculate how many pairs of dates are possible in one game. Then calculate how many calls of retail_mac() you need to test all of them.',
    notes: [
      `The search is small on purpose. It has ${LEFT} pairs of dates, because the game tells you most of the printed data. In tab 4, “How Many Guesses?”, the last of the five reference points has 133,590 possibilities. With an unknown document number of nine digits, ICAO’s formula there gives about 1.3 × 10^17 possibilities. That is more than ten million million times as many as here.`,
      'Python has SHA-1 in hashlib, but it has no DES. That is why the oracle calculates the checksums and decrypts for you.',
    ],
    links: [
      { href: 'https://doi.org/10.17487/RFC3174', label: 'RFC 3174: SHA-1, the hash function that makes these keys' },
      { href: 'https://doi.org/10.1109/SECURECOMM.2005.59', label: 'Juels, Molnar and Wagner (2005): the e-passport analysis that tab 4 quotes' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Make the keys for every pair of dates and test them on the checksum',
    prediction: 'Every fresh game is won: 100% success. The same program without the check digits wins no game.',
    explanation:
      'The way from the printed data to the keys is public, so your program can make the keys for every possible pair of dates. The recorded checksum M_IFD was calculated with K_MAC, so it tells you which pair is right. The chip and the reader never see a guess, so they cannot count wrong guesses or stop you. Triple-DES is not broken here: the keys are easy to find because few printed values are possible. The newer protocol PACE, in tab 6, also starts from printed data. But there, both sides also use fresh secret values in a key agreement, so a recording does not let anyone test guesses. This lab names PACE but does not build it.',
  },
  createGame: () => createBacSessionChallenge(),
};

const QUICK_REFERENCE =
  'Keep the name <code>recover</code> and its parameter <code>oracle</code>. <code>recover(oracle)</code> returns 32 bytes: <code>k_enc + k_mac</code>.';

export function mountPassportKeyChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  const workspace = mountStudentWorkspace(panel, {
    exercises: [bacSession],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find the two keys of an invented passport by testing possible dates on one recorded message.',
    intro:
      'The chip in a passport and its reader make two keys from data that is printed on the document. Someone who records their messages does not see these keys, but can test guesses on the recording later. You write this search in Python. To watch the lab do a similar search first, run a handshake in tab 3, and then start the search in tab 5, “One Recording, Searched”.',
    rules: `Every game invents a new document and records a new message. The documents are specimens, which means invented examples and not real passports. Every document number starts with SPEC. ${LEFT} pairs of dates are possible in one game, so a program that tries only one pair wins about 1 game in 11,000. You win a game when both keys that you return are right. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new document and a new recording. Your Python, the chip and the reader all run inside this page. No network and no card reader is used. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint: 'This shows what your program asked, what it received, and which keys were right.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Open tab 2, “From Print to Keys”. Write down every step from the printed data to K_Enc and K_MAC, in the right order.',
        'Write these steps in Python for one pair of dates. Test them with the example in the starter: your key seed must be the same.',
        'Write a program that tests only the first 1,000 pairs of dates. Predict how often it wins in 20 games, then run it.',
        'Test all pairs of dates. Say which recorded value tells you that a guess is right, and why the chip does not notice your guesses.',
        'In tab 4, choose a document number of nine digits that the searcher does not know. Compare the count with this game. Then read tab 6 and explain why a recording of PACE does not help.',
      ],
      handIn: 'Hand in your two programs, the exported results and three sentences that answer the last two steps.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'passport-key-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'passport-key-challenge.json',
  });
  // The shared quick reference describes return values of other labs. Here recover() returns the two keys.
  for (const item of panel.querySelectorAll('#student-python-reference li')) {
    if (item.textContent?.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
  }
  // The shared panel names the box with the printed text like the section around it.
  // Screen readers list both, so give the box a name of its own.
  const printed = panel.querySelector('#student-output');
  printed?.removeAttribute('aria-labelledby');
  printed?.setAttribute('aria-label', 'Printed text');
  return workspace;
}
