import { describe, expect, it } from "vitest";

import fixture from "../../python/fixtures/dictionary-game.json";
import starterFile from "../../python/starters/recover.py?raw";
import solutionFile from "../../python/solutions/enumerate.py?raw";
import { deriveLocalDataKey, publicParameter } from "../crypto/aes";
import { bytesToHex, equalBytes, utf8 } from "../crypto/bytes";
import { PYTHON_SOLUTION, PYTHON_STARTER } from "../student-challenge";
import {
  createDictionaryRecoveryGame,
  dictionaryCandidates,
  DICTIONARY_SIZE,
  LOCAL_QUERY_BUDGET,
  SERVER_QUERY_BUDGET,
} from "./dictionary-recovery";

const platform = (target: number) => ({
  pick: (limit: number) => {
    expect(limit).toBe(DICTIONARY_SIZE);
    return target;
  },
});

async function enumerate(mode: "local-mle" | "server-aided", target: number) {
  const game = createDictionaryRecoveryGame(mode, platform(target));
  const info = (await game.oracles.info(null)) as {
    dictionary: Uint8Array[];
    budget: number;
  };
  let answer: Uint8Array<ArrayBufferLike> = new Uint8Array();
  for (const candidate of info.dictionary.slice(0, info.budget)) {
    const result = (await game.oracles.test(candidate)) as { status: string };
    if (result.status === "match") {
      answer = candidate;
      break;
    }
  }
  return game.finish(game.parseResult(answer));
}

describe("Dedup Vault dictionary recovery Challenge", () => {
  it("reproduces the independent local-MLE fixture and public dictionary", () => {
    expect(bytesToHex(publicParameter())).toBe(fixture.publicParameterHex);
    expect(
      dictionaryCandidates().map((candidate) =>
        new TextDecoder().decode(candidate),
      ),
    ).toEqual(fixture.dictionary);
    const target = utf8(fixture.dictionary[fixture.localTargetIndex]!);
    expect(bytesToHex(deriveLocalDataKey(target))).toBe(
      fixture.localDataKeyHex,
    );
    expect(target).toHaveLength(32);
  });

  it("lets the complete local enumerator recover every one of eight targets", async () => {
    let wins = 0;
    for (let target = 0; target < DICTIONARY_SIZE; target += 1) {
      wins += Number((await enumerate("local-mle", target)).won);
    }
    expect(wins).toBe(8);
    expect(LOCAL_QUERY_BUDGET).toBe(8);
  });

  it("makes the fixed-order server enumerator succeed on exactly three of eight targets", async () => {
    let wins = 0;
    for (let target = 0; target < DICTIONARY_SIZE; target += 1) {
      wins += Number((await enumerate("server-aided", target)).won);
    }
    expect(wins).toBe(3);
    expect(SERVER_QUERY_BUDGET).toBe(3);
  });

  it("accepts only the exact returned dictionary bytes", async () => {
    const candidates = dictionaryCandidates();
    const game = createDictionaryRecoveryGame("local-mle", platform(5));
    await expect(
      game.finish(game.parseResult(candidates[5]!)),
    ).resolves.toMatchObject({ won: true });
    const wrong = createDictionaryRecoveryGame("local-mle", platform(5));
    await expect(
      wrong.finish(wrong.parseResult(candidates[4]!)),
    ).resolves.toMatchObject({ won: false });
    const empty = createDictionaryRecoveryGame("local-mle", platform(5));
    await expect(
      empty.finish(empty.parseResult(new Uint8Array())),
    ).resolves.toMatchObject({ won: false });
  });

  it("makes a blind uniform candidate guess a one-in-eight baseline", async () => {
    const guess = dictionaryCandidates()[0]!;
    let wins = 0;
    for (let target = 0; target < DICTIONARY_SIZE; target += 1) {
      const game = createDictionaryRecoveryGame("local-mle", platform(target));
      wins += Number((await game.finish(game.parseResult(guess))).won);
    }
    expect(wins).toBe(1);
  });

  it("fails closed on nonmembers, wrong return schemas and excess server queries", async () => {
    const invalid = createDictionaryRecoveryGame("local-mle", platform(0));
    await expect(invalid.oracles.test(new Uint8Array(32))).rejects.toThrow(
      /public dictionary/,
    );
    await expect(
      invalid.finish(invalid.parseResult(dictionaryCandidates()[0]!)),
    ).rejects.toThrow(/ended/);

    const schema = createDictionaryRecoveryGame("local-mle", platform(0));
    expect(() => schema.parseResult([...dictionaryCandidates()[0]!])).toThrow(
      /must return bytes/,
    );
    expect(() => schema.parseResult(new Uint8Array(31))).toThrow(
      /exact 32-byte/,
    );

    const limited = createDictionaryRecoveryGame("server-aided", platform(7));
    const candidates = dictionaryCandidates();
    for (let index = 0; index < SERVER_QUERY_BUDGET; index += 1) {
      await expect(
        limited.oracles.test(candidates[index]!),
      ).resolves.toMatchObject({ status: "no-match" });
    }
    await expect(limited.oracles.test(candidates[3]!)).resolves.toEqual({
      status: "rate-limited",
      remaining: 0,
    });
    await expect(limited.oracles.test(candidates[4]!)).rejects.toThrow(
      /Over budget/,
    );
  });

  it("copies public dictionary bytes and keeps browser sources identical to the kit", async () => {
    const game = createDictionaryRecoveryGame("local-mle", platform(0));
    const info = (await game.oracles.info(null)) as {
      dictionary: Uint8Array[];
    };
    expect(equalBytes(info.dictionary[0]!, dictionaryCandidates()[0]!)).toBe(
      true,
    );
    info.dictionary[0]!.fill(0);
    expect(equalBytes(info.dictionary[0]!, dictionaryCandidates()[0]!)).toBe(
      false,
    );
    expect(PYTHON_STARTER).toBe(starterFile);
    expect(PYTHON_SOLUTION).toBe(solutionFile);
  });
});
