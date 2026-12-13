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
    before:
      "new VoprfKeyServer({ limit: SERVER_BUDGET, authorized: [STUDENT_IDENTITY] })",
    after:
      "new VoprfKeyServer({ limit: SERVER_BUDGET + 1, authorized: [STUDENT_IDENTITY] })",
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
