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
    "Return the exact 32-byte target candidate, or empty bytes when the budget ends without recovery.",
  apiHint:
    "Call info(None) once for the copied public dictionary, mode and budget. test(candidate) accepts exact dictionary bytes and returns a status plus remaining budget.",
  starter: "function recover() { return new Uint8Array(); }",
  python: {
    starter: PYTHON_STARTER,
    apiHint:
      'def recover(oracle) -> bytes calls oracle.info(None), tests public candidate bytes and returns the matched candidate or b"".',
  },
  worked: {
    source: "function recover() { return new Uint8Array(); }",
    pythonSource: PYTHON_SOLUTION,
    title: "Enumerate within the declared budget",
    prediction:
      "Local MLE recovers every target; the fixed-order server strategy recovers exactly three of eight uniformly selected targets.",
    explanation:
      "The same loop has two outcomes because local deterministic equality is available for the whole dictionary, while the server-aided oracle evaluates only the first three guesses in an epoch.",
  },
} as const;

const exercises: StudentExercise<Uint8Array>[] = [
  {
    id: "challenge-local",
    label: "Local MLE: offline dictionary",
    description:
      "Enumerate all eight public files against deterministic local message-locked encryption.",
    ...shared,
    metric: {
      kind: "recovery",
      explanation:
        "Each trial uniformly samples a fresh target from eight same-length public files. Local MLE permits all eight checks, so complete enumeration has exact success probability one.",
    },
    card: withReading("challenge-local", {
      construction:
        "The lab’s existing first128(SHA-256(P ∥ file)) key derivation and AES-128-CTR data ciphertext",
      game: "Identify the exact stored file from a copied eight-file same-length dictionary.",
      budget: `${LOCAL_QUERY_BUDGET} candidate checks; nonmembers, malformed bytes and extra calls fail closed.`,
      predict:
        "Complete enumeration succeeds on every target. One uniformly random blind candidate succeeds with probability one in eight.",
      notes: [
        "This is a conditional result for the disclosed low-entropy dictionary, not a claim that every file is guessable.",
        "Upload timing, reference counts and deletion events can reveal metadata beyond ciphertext equality and length.",
      ],
    }),
    createGame: () => createDictionaryRecoveryGame("local-mle"),
  },
  {
    id: "challenge-server",
    label: "Server-aided: three online guesses",
    description:
      "Use the same attack under a fresh VOPRF server key and a three-evaluation principal/epoch budget.",
    ...shared,
    metric: {
      kind: "recovery",
      explanation: `Each trial uniformly samples a fresh target from ${DICTIONARY_SIZE} files and a fresh VOPRF server key. A fixed-order three-guess strategy has exact success probability three in eight.`,
    },
    card: withReading("challenge-server", {
      construction:
        "The lab’s existing RFC 9497 P256-SHA256 VOPRF adaptation and deterministic AES-128-CTR equality check",
      game: "Recover the exact target before the modeled principal’s epoch budget is exhausted.",
      budget: `${SERVER_QUERY_BUDGET} evaluated guesses; a fourth test call returns rate-limited without an evaluation.`,
      predict:
        "The fixed-order enumerator succeeds on exactly three of eight uniformly selected targets. A blind candidate succeeds with probability one in eight.",
      notes: [
        "The browser creates a fresh authoritative VOPRF key and epoch for every trial; no secret server key crosses the Worker bridge.",
        "The per-principal budget delays online guessing only while identity and epoch enforcement hold. It is not a secrecy proof.",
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
    goal: "Write Python that confirms which public candidate file the vault stored, then measure what the online budget changes.",
    intro:
      "Deterministic encrypted deduplication turns equality into a way to confirm low-entropy guesses. Your program searches the same public files first with local message-locked encryption and then behind a server-aided request budget. The measured difference shows how moving guesses online can slow recovery without turning a small dictionary into a secret.",
    rules:
      "Each trial uniformly selects one of eight same-length public byte strings. Call info(None) once, submit only exact dictionary members to test(candidate), and return the matched 32-byte value. Return empty bytes if the available checks end without a match. Local mode allows eight evaluations; server-aided mode permits three and returns rate-limited on a fourth call.",
    runtimeHint:
      "Python runs in an isolated Worker with an external deadline. The target ciphertext and fresh VOPRF server key remain in the browser; only the public dictionary and match, no-match or rate-limited replies cross the bridge.",
    traceHint:
      "The transcript records public candidate bytes and status replies. It never records the hidden target index or VOPRF secret key.",
    languages: ["python"],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Derive the one-in-eight blind-candidate baseline.",
        "Run complete local enumeration and explain its exact success.",
        "Run the same fixed ordering with three server evaluations.",
        "Explain which identity, epoch and compromise assumptions the budget needs.",
      ],
      handIn:
        "Submit the Python source, run identifier, successes and interval for both modes, plus one sentence explaining why three online guesses delay recovery but do not prove secrecy.",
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
