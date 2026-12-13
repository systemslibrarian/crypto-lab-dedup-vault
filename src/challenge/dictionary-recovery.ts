import {
  createBudgetedGame,
  type StudentGame,
  type WireValue,
} from "crypto-lab-hidden-bit/experiments";

import { deriveLocalDataKey, encryptData } from "../crypto/aes";
import { copyBytes, equalBytes, utf8 } from "../crypto/bytes";
import { deriveServerDataKey, VoprfKeyServer } from "../crypto/voprf";

export type RecoveryMode = "local-mle" | "server-aided";

const CANDIDATE_TEXTS = [
  "payroll closes friday at 17:00",
  "payroll closes friday at 18:00",
  "benefits roster spring 2027",
  "student aid roster spring 2027",
  "faculty salaries final 2026",
  "faculty salaries draft 2026",
  "campus budget approved 2027",
  "campus budget proposed 2027",
] as const;
const CANDIDATE_BYTES = CANDIDATE_TEXTS.map((text) =>
  utf8(text.padEnd(32, " ")),
);
const LOCAL_BUDGET = CANDIDATE_BYTES.length;
const SERVER_BUDGET = 3;
const SERVER_REFUSAL_CALL = SERVER_BUDGET + 1;
const STUDENT_IDENTITY = "student";

export interface RecoveryPlatform {
  pick(limit: number): number;
}

function uniformIndex(limit: number): number {
  if (!Number.isInteger(limit) || limit < 1 || limit > 0x1_0000_0000) {
    throw new Error(
      "The dictionary platform received an invalid sampling limit.",
    );
  }
  const ceiling = Math.floor(0x1_0000_0000 / limit) * limit;
  for (;;) {
    const word = crypto.getRandomValues(new Uint32Array(1))[0]!;
    if (word < ceiling) return word % limit;
  }
}

const webPlatform: RecoveryPlatform = { pick: uniformIndex };

function candidateIndex(value: Uint8Array): number {
  return CANDIDATE_BYTES.findIndex((candidate) => equalBytes(candidate, value));
}

function parseRecovery(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new TypeError(
      "recover(oracle) must return bytes, not a list, text or number.",
    );
  }
  if (raw.length !== 0 && raw.length !== 32) {
    throw new TypeError(
      "recover(oracle) must return one exact 32-byte dictionary value, or empty bytes when no value was recovered.",
    );
  }
  return raw.slice();
}

export function dictionaryCandidates(): Uint8Array[] {
  return CANDIDATE_BYTES.map(copyBytes);
}

/** A fresh exact recovery game over the lab's existing local-MLE or VOPRF path. */
export function createDictionaryRecoveryGame(
  mode: RecoveryMode,
  platform: RecoveryPlatform = webPlatform,
): StudentGame<Uint8Array> {
  const targetIndex = platform.pick(CANDIDATE_BYTES.length);
  if (
    !Number.isInteger(targetIndex) ||
    targetIndex < 0 ||
    targetIndex >= CANDIDATE_BYTES.length
  ) {
    throw new Error(
      "The dictionary platform returned an invalid target index.",
    );
  }
  const target = copyBytes(CANDIDATE_BYTES[targetIndex]!);
  const server =
    mode === "server-aided"
      ? new VoprfKeyServer({
          limit: SERVER_BUDGET,
          authorized: [STUDENT_IDENTITY],
        })
      : undefined;
  const trustedPublicKey = server?.publicKey();
  const targetCiphertext =
    mode === "local-mle"
      ? encryptData(deriveLocalDataKey(target), target)
      : encryptData(server!.compromisedEvaluate(target).slice(0, 16), target);
  const logicalBudget = mode === "local-mle" ? LOCAL_BUDGET : SERVER_BUDGET;
  let testCalls = 0;

  return createBudgetedGame({
    // Server mode permits one extra call only so the real key server can return
    // its explicit rate-limited response without evaluating a fourth guess.
    budget: mode === "local-mle" ? LOCAL_BUDGET : SERVER_REFUSAL_CALL,
    publicLimit: 1,
    methods: {
      info: {
        counted: false,
        run(argument): WireValue {
          if (argument !== null) throw new TypeError("Call info(None).");
          return {
            mode,
            dictionary: CANDIDATE_BYTES.map(copyBytes),
            budget: logicalBudget,
            remaining: logicalBudget,
          };
        },
      },
      test: {
        counted: true,
        run(argument): WireValue {
          if (!(argument instanceof Uint8Array)) {
            throw new TypeError(
              "test(candidate) requires bytes from the public dictionary.",
            );
          }
          const guessIndex = candidateIndex(argument);
          if (guessIndex < 0) {
            throw new TypeError(
              "test(candidate) accepts only an exact member of the public dictionary.",
            );
          }
          testCalls += 1;
          if (mode === "local-mle") {
            const guessCiphertext = encryptData(
              deriveLocalDataKey(argument),
              argument,
            );
            return {
              status: equalBytes(guessCiphertext, targetCiphertext)
                ? "match"
                : "no-match",
              remaining: Math.max(0, LOCAL_BUDGET - testCalls),
            };
          }
          const derivation = deriveServerDataKey(
            argument,
            server!,
            STUDENT_IDENTITY,
            trustedPublicKey!,
          );
          if (derivation.status !== "ok") {
            return {
              status: derivation.status,
              remaining: derivation.remaining,
            };
          }
          const guessCiphertext = encryptData(
            derivation.transcript.dataKey,
            argument,
          );
          return {
            status: equalBytes(guessCiphertext, targetCiphertext)
              ? "match"
              : "no-match",
            remaining: derivation.transcript.remaining,
          };
        },
      },
    },
    parseResult: parseRecovery,
    judge(candidate) {
      const returnedCandidate =
        candidate.length === 32 && candidateIndex(candidate) >= 0;
      const exactTarget = equalBytes(candidate, target);
      const won = returnedCandidate && exactTarget;
      return {
        won,
        title: won
          ? "Exact stored file recovered"
          : "Stored file not recovered",
        detail: won
          ? "The returned bytes are the exact target selected for this fresh trial."
          : "Return the exact target dictionary bytes; empty bytes record that this trial was not recovered.",
        record: {
          mode,
          returned_index: returnedCandidate ? candidateIndex(candidate) : -1,
          exhausted_budget: testCalls >= logicalBudget,
        },
      };
    },
  });
}

export const DICTIONARY_SIZE = CANDIDATE_BYTES.length;
export const LOCAL_QUERY_BUDGET = LOCAL_BUDGET;
export const SERVER_QUERY_BUDGET = SERVER_BUDGET;
