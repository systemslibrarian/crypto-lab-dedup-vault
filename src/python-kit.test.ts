/// <reference types="node" />
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import {
  LOCAL_QUERY_BUDGET,
  SERVER_QUERY_BUDGET,
} from "./challenge/dictionary-recovery";
import { PYTHON_SOLUTION, PYTHON_STARTER } from "./student-challenge";

const kit = resolve("python");
const read = (path: string): string => readFileSync(resolve(kit, path), "utf8");

// The kit needs Python 3.10 or newer and nothing else. Where it is missing,
// the last test below is reported as skipped.
const python = spawnSync(
  "python3",
  ["-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"],
  { encoding: "utf8" },
);
const pythonReady = !python.error && python.status === 0;

describe("take-home Python kit", () => {
  it("ships the same starter, worked solution and helpers as the page", () => {
    expect(read("starters/recover.py")).toBe(PYTHON_STARTER);
    expect(read("solutions/enumerate.py")).toBe(PYTHON_SOLUTION);
    expect(read("labkit/helpers.py")).toBe(
      readFileSync(
        resolve("node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py"),
        "utf8",
      ),
    );
  });

  it("states the same budgets and time limit as the page game", () => {
    const oracle = read("oracle.py");
    expect(LOCAL_QUERY_BUDGET).toBe(8);
    expect(oracle).toContain(
      "LOCAL_BUDGET = len(DICTIONARY)          # 8 test calls in local mode",
    );
    expect(oracle).toContain(
      `SERVER_BUDGET = FIXTURE["serverBudget"]  # ${SERVER_QUERY_BUDGET} answered test calls`,
    );
    expect(read("run_game.py")).toContain("TIME_LIMIT = 4.0 ");
  });

  it.skipIf(!pythonReady)(
    "passes its own tests (python3 -m unittest)",
    () => {
      const run = spawnSync(
        "python3",
        ["-m", "unittest", "discover", "-s", "tests"],
        {
          cwd: kit,
          encoding: "utf8",
          timeout: 120_000,
          env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
        },
      );
      const summary = run.stderr.trim().split("\n").slice(-3).join(" | ");
      console.info(`python kit: ${summary}`);
      expect(run.status, run.stderr.slice(-3000)).toBe(0);
    },
    150_000,
  );
});
