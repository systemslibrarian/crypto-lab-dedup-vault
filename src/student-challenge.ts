import "crypto-lab-hidden-bit/experiments/style.css";
import {
  mountStudentWorkspace,
  type StudentExercise,
} from "crypto-lab-hidden-bit/experiments";

import starter from "../python/starters/recover.py?raw";
import solution from "../python/solutions/enumerate.py?raw";
import {
  createDictionaryRecoveryGame,
  DICTIONARY_SIZE,
  LOCAL_QUERY_BUDGET,
  SERVER_QUERY_BUDGET,
} from "./challenge/dictionary-recovery";
import { withReading } from "./reading";

export const PYTHON_STARTER = starter;
export const PYTHON_SOLUTION = solution;

const shared = {
  inputHint:
    'Return the stored file as 32 bytes, or b"" (empty bytes) if you did not find it.',
  apiHint:
    'oracle.info(None) returns the mode, the dictionary (8 files, 32 bytes each), your budget and the calls remaining; call it once. oracle.test(candidate) takes one file from the dictionary and returns {"status": ..., "remaining": ...}. The status is "match" or "no-match"; in server-aided mode a 4th call returns "rate-limited".',
  starter: "function recover() { return new Uint8Array(); }",
  python: {
    starter: PYTHON_STARTER,
    apiHint:
      'def recover(oracle) -> bytes: call oracle.info(None) once, test files with oracle.test(candidate), and return the stored file or b"".',
  },
  worked: {
    source: "function recover() { return new Uint8Array(); }",
    pythonSource: PYTHON_SOLUTION,
    title: "Test the dictionary files in order",
    prediction: `Local MLE: wins every game (100%), because all ${DICTIONARY_SIZE} files can be tested. Server-aided: wins 3 of 8 games (37.5%), because only the first ${SERVER_QUERY_BUDGET} files can be tested.`,
    explanation:
      "In one game, the same file always gives the same ciphertext, and two different files give different ciphertexts. So if you encrypt a guess and get the stored ciphertext, the guess is the stored file. With local keys, anyone can compute the key from a guess, so every file in a short public list can be tested, and the loop always finds the stored file. With server-aided keys, the same test needs the key server, which answers only three times. The same loop now finds the file only when it is one of the first three files. One blind guess among the other five after three misses raises this to 4 games in 8 (3/8 + 5/8 × 1/5), and no program can do better with three answers. This slows guessing down. It does not make a file from a short public list secret.",
  },
} as const;

export const exercises: StudentExercise<Uint8Array>[] = [
  {
    id: "challenge-local",
    label: "Local MLE: offline dictionary",
    description:
      "Local message-locked encryption: the key is computed from the file itself, with no secret. Anyone can encrypt a guess and compare, so every guess can be tested without asking anyone.",
    ...shared,
    metric: {
      kind: "recovery",
      explanation: `The success rate is wins divided by completed games. Each game picks the stored file at random from ${DICTIONARY_SIZE} public files, each with the same chance, and answers ${LOCAL_QUERY_BUDGET} test calls. Compare the rate with your own prediction.`,
    },
    card: withReading("challenge-local", {
      construction:
        "key = first128(SHA-256(P ∥ file)), where P is a public 16-byte value; ciphertext = AES-128-CTR(key, counter 0, file). The same file always gives the same ciphertext.",
      game: `The vault stores one of ${DICTIONARY_SIZE} public 32-byte files. test(candidate) encrypts your guess in the same way and tells you whether the result equals the stored ciphertext. Each call stands for a check that an attacker can do alone, offline.`,
      budget: `${LOCAL_QUERY_BUDGET} test calls, one for each file. A 9th call, a file that is not in the dictionary, or a value that is not bytes ends the game as an error.`,
      predict:
        "How often does a program that tests every file win? How often does one blind guess, with no test call, win?",
      notes: [
        "This works because the list of possible files is short and public. A file that an attacker cannot guess is not found this way.",
        "A storage service also sees file length, upload time, reference counts and deletions. This game does not use them.",
      ],
    }),
    createGame: () => createDictionaryRecoveryGame("local-mle"),
  },
  {
    id: "challenge-server",
    label: "Server-aided: three online guesses",
    description:
      "Server-aided encryption: the key comes from a key server that holds a secret key. Every test of a guess needs one answer from the server, and the server answers only three times.",
    ...shared,
    metric: {
      kind: "recovery",
      explanation: `The success rate is wins divided by completed games. Each game picks the stored file at random from ${DICTIONARY_SIZE} public files, each with the same chance, makes a new server key and answers ${SERVER_QUERY_BUDGET} test calls. Compare the rate with your own prediction.`,
    },
    card: withReading("challenge-server", {
      construction:
        "key = first128(VOPRF output for the file), from the RFC 9497 P256-SHA256 VOPRF with the server's secret key; ciphertext = AES-128-CTR(key, counter 0, file).",
      game: `The same ${DICTIONARY_SIZE} files and the same test(candidate). Now each test call needs one VOPRF answer from the key server, and the server answers ${SERVER_QUERY_BUDGET} times for you in this game.`,
      budget: `${SERVER_QUERY_BUDGET} test calls are answered. The 4th call returns "rate-limited" and tests nothing. A 5th call ends the game as an error.`,
      predict:
        "What success rate do you expect for the same program now? Can a program do better than testing three files and then giving up?",
      notes: [
        "Every game has a new VOPRF secret key. It stays in the page, outside your Python program.",
        "The limit holds only while the server can tell users and time periods apart. More accounts, a later time period or a stolen server key give more guesses. The limit slows guessing down; it does not make the file secret.",
      ],
    }),
    createGame: () => createDictionaryRecoveryGame("server-aided"),
  },
];

export function mountDedupVaultChallenge(panel: HTMLElement): void {
  panel.classList.add("student-workspace");
  panel.setAttribute("aria-label", "Challenge");
  mountStudentWorkspace(panel, {
    exercises,
    kind: "Recover",
    level: "Advanced",
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    goal: "Write a Python program that finds which file from a short public list the vault stored, and measure how a key server's limit on guesses changes your success.",
    intro:
      "In message-locked encryption, the key is made from the file itself. So the same file always gives the same ciphertext, and a guess can be tested: encrypt it and compare. Your program gets a public list of eight possible files, and the vault stores one of them. First the keys are local, so every guess can be tested. Then the keys come from a key server that answers only three times.",
    rules:
      'Each game picks one of the eight files at random. All eight are public, and each is exactly 32 bytes. Call oracle.info(None) once. Call oracle.test(candidate) only with a file from the dictionary. Return the stored file, or b"" if you did not find it. Local MLE answers 8 test calls. Server-aided answers 3 test calls; the 4th returns "rate-limited", and a 5th ends the game. A second info call, a file that is not in the dictionary, or an error in your program also ends the game as an error, never as a win.',
    runtimeHint:
      "Your Python runs in a separate sandbox in this page, with 4 seconds for each game. The stored file, its ciphertext and the server key stay outside it. Your program sees only the dictionary and the replies of test.",
    traceHint:
      "After a run, the calls of the last game are listed: the files that you tested and the replies. The stored file and the server key are never shown.",
    languages: ["python"],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Before you run anything, compute how often one blind guess wins.",
        "Predict the success rate of the worked loop in Local MLE mode, run it, and explain the result.",
        "Predict the rate of the same loop in Server-aided mode, run it, and compare.",
        "Change the program so that it makes one blind guess after three misses. Predict the new success rate, then measure it.",
        "Name one way an attacker could get more than three guesses: more accounts, a later time period, or a stolen server key.",
      ],
      handIn:
        "Your Python program, the wins, games and interval for both modes, and one sentence on why three online guesses slow the attack down but do not make the file secret.",
    },
    defaultTrials: 20,
    maxTrials: 200,
    pythonKit: {
      href: "dedup-vault-python-kit.zip",
      label: "Download the Python kit",
    },
    exportFilename: "dedup-vault-dictionary-recovery.json",
  });
}
