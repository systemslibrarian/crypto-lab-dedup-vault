// Tier A mutation gate for the Dedup Vault Challenge. Run only from a
// committed baseline. Every source mutation must build, move the complete
// production artifact hash, fail its named assertion, restore byte-for-byte,
// return to the original hash, and pass the owner again.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const sourceFile = "src/challenge/dictionary-recovery.ts";
const cases = [
  {
    name: "non-dictionary candidates reach the equality oracle",
    before: "if (guessIndex < 0) {",
    after: "if (guessIndex < -1) {",
    owner:
      "fails closed on nonmembers, wrong return schemas and excess server queries",
  },
  {
    name: "local ciphertext mismatch is reported as a match",
    before:
      'status: equalBytes(guessCiphertext, targetCiphertext)\n                ? "match"\n                : "no-match",\n              remaining: Math.max(0, LOCAL_BUDGET - testCalls),',
    after:
      'status: !equalBytes(guessCiphertext, targetCiphertext)\n                ? "match"\n                : "no-match",\n              remaining: Math.max(0, LOCAL_BUDGET - testCalls),',
    owner:
      "lets the complete local enumerator recover every one of eight targets",
  },
  {
    name: "server ciphertext mismatch is reported as a match",
    before:
      'status: equalBytes(guessCiphertext, targetCiphertext)\n              ? "match"\n              : "no-match",\n            remaining: derivation.transcript.remaining,',
    after:
      'status: !equalBytes(guessCiphertext, targetCiphertext)\n              ? "match"\n              : "no-match",\n            remaining: derivation.transcript.remaining,',
    owner:
      "makes the fixed-order server enumerator succeed on exactly three of eight targets",
  },
  {
    name: "server evaluates a fourth online guess",
    before: "limit: SERVER_BUDGET,",
    after: "limit: SERVER_BUDGET + 1,",
    owner:
      "fails closed on nonmembers, wrong return schemas and excess server queries",
  },
  {
    name: "wrong returned candidate is treated as the exact target",
    before: "const exactTarget = equalBytes(candidate, target);",
    after: "const exactTarget = !equalBytes(candidate, target);",
    owner: "accepts only the exact returned dictionary bytes",
  },
  {
    name: "dictionary membership alone is treated as a recovery win",
    before: "const won = returnedCandidate && exactTarget;",
    after: "const won = returnedCandidate || exactTarget;",
    owner: "accepts only the exact returned dictionary bytes",
  },
  {
    name: "local game answers a ninth test call",
    before:
      'budget: mode === "local-mle" ? LOCAL_BUDGET : SERVER_REFUSAL_CALL,',
    after:
      'budget: mode === "local-mle" ? LOCAL_BUDGET + 1 : SERVER_REFUSAL_CALL,',
    owner: "refuses a ninth local test call as an error, never a win",
  },
  {
    name: "server game answers a fifth test call",
    before: "const SERVER_REFUSAL_CALL = SERVER_BUDGET + 1;",
    after: "const SERVER_REFUSAL_CALL = SERVER_BUDGET + 2;",
    owner:
      "fails closed on nonmembers, wrong return schemas and excess server queries",
  },
  {
    name: "info may be called twice",
    before: "publicLimit: 1,",
    after: "publicLimit: 2,",
    owner: "info answers once, only to None, and discloses only public values",
  },
  {
    name: "info accepts an argument other than None",
    before:
      "if (argument !== null) throw new TypeError(messages.infoArgument);",
    after:
      "if (argument === undefined) throw new TypeError(messages.infoArgument);",
    owner: "info answers once, only to None, and discloses only public values",
  },
  {
    name: "info discloses the stored file",
    before: "mode,\n            dictionary: CANDIDATE_BYTES.map(copyBytes),",
    after:
      "mode,\n            stored: copyBytes(target),\n            dictionary: CANDIDATE_BYTES.map(copyBytes),",
    owner: "info answers once, only to None, and discloses only public values",
  },
  {
    name: "test accepts a plain array of byte values",
    before:
      "if (!(argument instanceof Uint8Array)) {\n            throw new TypeError(messages.testNotBytes);",
    after:
      "if (Array.isArray(argument)) argument = Uint8Array.from(argument);\n          if (!(argument instanceof Uint8Array)) {\n            throw new TypeError(messages.testNotBytes);",
    owner: "refuses arrays, text and non-members before any evaluation",
  },
  {
    name: "returned arrays are judged as bytes",
    before:
      "if (!(raw instanceof Uint8Array)) {\n    throw new TypeError(messages.returnNotBytes);\n  }\n  if (raw.length !== 0 && raw.length !== 32) {\n    throw new TypeError(messages.returnLength);\n  }\n  return raw.slice();",
    after:
      "if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) {\n    throw new TypeError(messages.returnNotBytes);\n  }\n  if (raw.length !== 0 && raw.length !== 32) {\n    throw new TypeError(messages.returnLength);\n  }\n  return Uint8Array.from(raw as ArrayLike<number>);",
    owner:
      "fails closed on nonmembers, wrong return schemas and excess server queries",
  },
  {
    name: "returned bytes of any short length are judged",
    before: "if (raw.length !== 0 && raw.length !== 32) {",
    after: "if (raw.length > 32) {",
    owner:
      "fails closed on nonmembers, wrong return schemas and excess server queries",
  },
  {
    name: "the stored file is always the first one",
    before: "if (word < ceiling) return word % limit;",
    after: "if (word < ceiling) return 0;",
    owner:
      "draws a fresh uniform target with crypto.getRandomValues in every game",
  },
  {
    name: "a wrong dictionary file gets the wrong explanation",
    before: "? messages.wrongDetail",
    after: "? messages.outsideDetail",
    owner: "explains every result in its own words",
  },
];

function run(command, args, timeout = 300_000) {
  return spawnSync(command, args, {
    encoding: "utf8",
    env: { ...process.env, CI: "1", NO_COLOR: "1" },
    maxBuffer: 32 * 1024 * 1024,
    timeout,
  });
}

function output(result) {
  return `${result.stdout ?? ""}${result.stderr ?? ""}`;
}

function requirePass(result, label) {
  if (result.status !== 0 || result.error || result.signal) {
    throw new Error(
      `${label} failed (status ${result.status}, signal ${result.signal ?? "none"}):\n${output(result).slice(-4000)}`,
    );
  }
}

function build(label) {
  requirePass(run("npm", ["run", "build"]), label);
}

function artifactHash() {
  const hash = createHash("sha256");
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else hash.update(path).update(readFileSync(path));
    }
  };
  walk("dist");
  return hash.digest("hex");
}

function owner(title) {
  return run("npx", [
    "vitest",
    "run",
    "src/challenge/dictionary-recovery.test.ts",
    "-t",
    title,
  ]);
}

function requireOwnerGreen(result, testCase, label) {
  requirePass(result, label);
  const text = output(result);
  if (!/Tests\s+1 passed\b/.test(text) || /Tests\s+1 failed\b/.test(text)) {
    throw new Error(
      `${testCase.name}: ${label} did not run exactly one passing owner:\n${text.slice(-3000)}`,
    );
  }
}

function requireOwnerRed(result, testCase) {
  const text = output(result);
  if (result.status === 0) {
    throw new Error(`${testCase.name}: mutation survived its owner`);
  }
  if (
    /No test files found|Cannot find module|Failed to load|error TS\d+|Test timed out|timeout of/.test(
      text,
    )
  ) {
    throw new Error(
      `${testCase.name}: infrastructure failure is not a mutation kill:\n${text.slice(-3000)}`,
    );
  }
  if (!text.includes(testCase.owner) || !/Tests\s+1 failed\b/.test(text)) {
    throw new Error(
      `${testCase.name}: named owner did not fail exactly once:\n${text.slice(-3000)}`,
    );
  }
  return text;
}

if (run("git", ["diff", "--quiet", "HEAD", "--", sourceFile]).status !== 0) {
  throw new Error(`commit ${sourceFile} before running Challenge mutations`);
}

build("baseline build");
const baseline = artifactHash();
requirePass(run("npx", ["vitest", "run"]), "whole unmutated unit suite");
const evidence = [];

for (const [index, testCase] of cases.entries()) {
  requireOwnerGreen(owner(testCase.owner), testCase, "baseline owner");
  const original = readFileSync(sourceFile, "utf8");
  if (original.split(testCase.before).length !== 2) {
    throw new Error(`${testCase.name}: source anchor must occur exactly once`);
  }
  let mutationFailure;
  let restoreFailure;
  try {
    writeFileSync(
      sourceFile,
      original.replace(testCase.before, testCase.after),
    );
    const diff = output(
      run("git", ["diff", "--no-ext-diff", "--", sourceFile], 60_000),
    );
    if (!diff.trim()) {
      throw new Error(`${testCase.name}: mutation produced no source diff`);
    }
    build(`${testCase.name}: mutant build`);
    const mutantHash = artifactHash();
    if (mutantHash === baseline) {
      throw new Error(
        `${testCase.name}: production artifact hash did not move`,
      );
    }
    const failure = requireOwnerRed(owner(testCase.owner), testCase);
    evidence.push({
      name: testCase.name,
      sourceFile,
      owningTest: testCase.owner,
      baselineHash: baseline,
      mutantHash,
      sourceDiffNonEmpty: true,
      artifactHashMoved: true,
      owningTestFailed: true,
      failureExcerpt: failure
        .split("\n")
        .filter((line) => /AssertionError|expected|received|FAIL/.test(line))
        .slice(0, 8),
    });
  } catch (error) {
    mutationFailure = error;
  } finally {
    writeFileSync(sourceFile, original);
    if (readFileSync(sourceFile, "utf8") !== original) {
      restoreFailure = new Error(
        `${testCase.name}: source did not restore byte-for-byte`,
      );
    }
    try {
      build(`${testCase.name}: restore build`);
      if (artifactHash() !== baseline) {
        restoreFailure = new Error(
          `${testCase.name}: restored production hash differs from baseline`,
        );
      }
    } catch (error) {
      restoreFailure = error;
    }
  }
  if (restoreFailure) throw restoreFailure;
  if (mutationFailure) throw mutationFailure;
  requireOwnerGreen(owner(testCase.owner), testCase, "restored owner");
  evidence.at(-1).restoredGreen = true;
  writeFileSync(
    "challenge-mutation-evidence.json",
    `${JSON.stringify(evidence, null, 2)}\n`,
  );
  console.info(`caught ${index + 1}/${cases.length}: ${testCase.name}`);
}

requirePass(run("npx", ["vitest", "run"]), "whole restored unit suite");
console.info(
  `all ${evidence.length}/${cases.length} Challenge mutations caught; source and production artifact restored exactly`,
);
