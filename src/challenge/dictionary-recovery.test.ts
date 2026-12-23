import { describe, expect, it, vi } from "vitest";

import fixture from "../../python/fixtures/dictionary-game.json";
import messages from "../../python/fixtures/messages.json";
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

/** The index of the stored file in one game made with the page's own random source. */
async function enumerateFresh(): Promise<number> {
  const game = createDictionaryRecoveryGame("local-mle");
  for (const [index, candidate] of dictionaryCandidates().entries()) {
    const reply = (await game.oracles.test(candidate)) as { status: string };
    if (reply.status === "match") {
      await game.finish(game.parseResult(candidate));
      return index;
    }
  }
  throw new Error("no file matched");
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
    expect(fixture.serverBudget).toBe(SERVER_QUERY_BUDGET);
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

  it("info answers once, only to None, and discloses only public values", async () => {
    for (const [mode, budget] of [
      ["local-mle", 8],
      ["server-aided", 3],
    ] as const) {
      const game = createDictionaryRecoveryGame(mode, platform(4));
      expect(await game.oracles.info(null)).toEqual({
        mode,
        dictionary: dictionaryCandidates(),
        budget,
        remaining: budget,
      });
      await expect(game.oracles.info(null)).rejects.toThrow(
        messages.publicLimit,
      );
      await expect(
        game.oracles.test(dictionaryCandidates()[4]!),
      ).rejects.toThrow(messages.ended);
    }
    for (const argument of [undefined, [], "None", 0]) {
      const game = createDictionaryRecoveryGame("local-mle", platform(0));
      await expect(game.oracles.info(argument)).rejects.toThrow(
        messages.infoArgument,
      );
    }
  });

  it("refuses a ninth local test call as an error, never a win", async () => {
    const game = createDictionaryRecoveryGame("local-mle", platform(7));
    const replies = [];
    for (const candidate of dictionaryCandidates()) {
      replies.push(await game.oracles.test(candidate));
    }
    expect(replies).toEqual(
      [7, 6, 5, 4, 3, 2, 1, 0].map((remaining, index) => ({
        status: index === 7 ? "match" : "no-match",
        remaining,
      })),
    );
    await expect(game.oracles.test(dictionaryCandidates()[7]!)).rejects.toThrow(
      messages.overBudget.replace("{budget}", "8").replace("{call}", "9"),
    );
    await expect(
      game.finish(game.parseResult(dictionaryCandidates()[7]!)),
    ).rejects.toThrow(messages.ended);
  });

  it("refuses arrays, text and non-members before any evaluation", async () => {
    const member = dictionaryCandidates()[2]!;
    for (const argument of [[...member], "text", null, [member]]) {
      const game = createDictionaryRecoveryGame("local-mle", platform(2));
      await expect(game.oracles.test(argument)).rejects.toThrow(
        messages.testNotBytes,
      );
    }
    for (const argument of [
      new Uint8Array(32),
      member.slice(0, 31),
      new Uint8Array([...member, 32]),
    ]) {
      const game = createDictionaryRecoveryGame("server-aided", platform(2));
      await expect(game.oracles.test(argument)).rejects.toThrow(
        messages.testNotMember,
      );
    }
  });

  it("explains every result in its own words", async () => {
    const candidates = dictionaryCandidates();
    for (const [answer, won, title, detail] of [
      [candidates[2]!, true, messages.wonTitle, messages.wonDetail],
      [new Uint8Array(), false, messages.lostTitle, messages.emptyDetail],
      [candidates[3]!, false, messages.lostTitle, messages.wrongDetail],
      [new Uint8Array(32), false, messages.lostTitle, messages.outsideDetail],
    ] as const) {
      const game = createDictionaryRecoveryGame("local-mle", platform(2));
      expect(await game.finish(game.parseResult(answer))).toMatchObject({
        won,
        title,
        detail,
      });
    }
    const schema = createDictionaryRecoveryGame("local-mle", platform(2));
    expect(() => schema.parseResult("text")).toThrow(messages.returnNotBytes);
    expect(() => schema.parseResult(new Uint8Array(33))).toThrow(
      messages.returnLength,
    );
  });

  it("draws a fresh uniform target with crypto.getRandomValues in every game", async () => {
    const spy = vi.spyOn(globalThis.crypto, "getRandomValues");
    const counts = new Array<number>(DICTIONARY_SIZE).fill(0);
    try {
      for (let game = 0; game < 400; game += 1) {
        const outcome = await enumerateFresh();
        counts[outcome] = (counts[outcome] ?? 0) + 1;
      }
      expect(spy).toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
    // Expected 50 per file; 20 and 80 are 4.5 standard deviations away.
    for (const count of counts) {
      expect(count).toBeGreaterThanOrEqual(20);
      expect(count).toBeLessThanOrEqual(80);
    }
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
