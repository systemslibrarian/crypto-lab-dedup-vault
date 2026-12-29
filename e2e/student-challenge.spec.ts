import { expect, test, type Page } from "@playwright/test";

import messages from "../python/fixtures/messages.json" with { type: "json" };

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("./#challenge");
  await expect(page.locator("#student-code")).toBeVisible({
    timeout: 180_000,
  });
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator("#student-worked");
  if ((await disclosure.getAttribute("open")) === null) {
    await disclosure.locator("summary").click();
  }
  await page.locator("#student-load-worked").click();
}

async function runBatch(page: Page, trials = 10): Promise<number> {
  await page.locator("#student-trials").fill(String(trials));
  await page.locator("#student-run").click();
  await expect(page.locator("#student-state")).toHaveAttribute(
    "data-state",
    "complete",
    { timeout: 180_000 },
  );
  await expect(page.locator("#student-completed")).toHaveText(String(trials));
  return Number(await page.locator("#student-wins").textContent());
}

test.describe("Python Challenge", () => {
  test.setTimeout(300_000);

  test("standard identity, order, placement, lazy runtime and legacy links remain exact", async ({
    page,
  }) => {
    const pythonRequests: string[] = [];
    page.on("request", (request) => {
      if (request.url().includes("/pyodide/"))
        pythonRequests.push(request.url());
    });
    await page.goto(".");
    await expect(page.locator("html")).toHaveAttribute(
      "data-app-ready",
      "true",
    );
    await expect(page.locator(".cl-hero + .challenge-callout a")).toHaveText(
      "🎯 Challenge — write your own attack in Python and measure it →",
    );
    await expect(page.locator("main > section").last()).toHaveId("challenge");
    expect(pythonRequests).toEqual([]);
    for (const anchor of [
      "student-adversary",
      "attack-challenge",
      "challenge",
    ]) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator("#student-code")).toBeVisible({
        timeout: 180_000,
      });
    }
    await expect(page.locator("#challenge h2")).toHaveText("Challenge");
    await expect(page.locator(".challenge-kind")).toHaveText("Recover");
    await expect(page.locator(".challenge-level")).toHaveText("Advanced");
    await expect(page.locator("#challenge")).toHaveAttribute(
      "data-language",
      "python",
    );
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator("#student-code")).toHaveValue(
      /^def recover\(oracle\) -> bytes:/,
    );
    expect(
      await page
        .locator("[data-challenge-part]")
        .evaluateAll((nodes) =>
          nodes.map((node) => (node as HTMLElement).dataset.challengePart),
        ),
    ).toEqual([
      "title",
      "goal",
      "intro",
      "reference",
      "editor",
      "execution",
      "results",
      "solution",
      "share",
      "kit",
    ]);
    await expect(page.locator("#student-python-kit a")).toHaveAttribute(
      "href",
      "dedup-vault-python-kit.zip",
    );
    expect(pythonRequests).toEqual([]);
  });

  test("worked enumeration recovers every local target while the unchanged starter does not", async ({
    page,
  }) => {
    await enter(page);
    expect(await runBatch(page)).toBe(0);
    await expect(page.locator("#student-trial")).toContainText(
      /not recovered/i,
    );
    await loadWorked(page);
    expect(await runBatch(page, 10)).toBe(10);
    await expect(page.locator("#student-trial")).toContainText(
      /exact stored file recovered/i,
    );
    await expect(page.locator("#student-reference-values")).toContainText(
      "wins every game (100%), because all 8 files can be tested",
    );
    await expect(page.locator("#student-stat-explanation")).toContainText(
      "answers 8 test calls",
    );
  });

  test("the same worked ordering measures the three-of-eight server boundary", async ({
    page,
  }) => {
    await enter(page);
    await page.locator("#student-exercise").selectOption("challenge-server");
    await loadWorked(page);
    const wins = await runBatch(page, 40);
    expect(wins).toBeGreaterThanOrEqual(3);
    expect(wins).toBeLessThanOrEqual(27);
    await expect(page.locator("#student-reference-values")).toContainText(
      "wins 3 of 8 games (37.5%), because only the first 3 files can be tested",
    );
    await expect(page.locator("#student-stat-explanation")).toContainText(
      "answers 3 test calls",
    );
    await expect(page.locator("#student-trial")).toContainText(
      /stored file (not )?recovered/i,
    );
  });

  test("edits retire results, no-op events preserve them, reruns are fresh, and duplicate submissions are ignored", async ({
    page,
  }) => {
    await enter(page);
    await page.locator("#student-trials").fill("10");
    await page.locator("#student-run").click();
    await page.locator("#student-run").dispatchEvent("click");
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-state",
      "complete",
      { timeout: 180_000 },
    );
    const first = await page
      .locator("#student-state")
      .getAttribute("data-run-id");
    await expect(page.locator("#student-batches-attempted")).toHaveText("1");
    await page.locator("#student-code").dispatchEvent("input");
    await page.locator("#student-trials").dispatchEvent("input");
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-state",
      "complete",
    );
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-run-id",
      first!,
    );
    await page.locator("#student-run").click();
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-state",
      "complete",
      { timeout: 180_000 },
    );
    expect(
      await page.locator("#student-state").getAttribute("data-run-id"),
    ).not.toBe(first);
    await expect(page.locator("#student-batches-attempted")).toHaveText("2");
    await page
      .locator("#student-code")
      .fill('def recover(oracle) -> bytes:\n    return b"changed"\n');
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-state",
      "retired",
    );
    await expect(page.locator("#student-state")).toContainText("Run again");
  });

  test("fail-closed errors identify wrong types, exceptions, timeout and oversized sharing", async ({
    page,
  }) => {
    await enter(page);
    for (const [source, message] of [
      [
        'def recover(oracle) -> bytes:\n    return "not bytes"\n',
        "must return bytes",
      ],
      [
        "def recover(oracle) -> bytes:\n    raise ValueError('student boom')\n",
        "student boom",
      ],
    ] as const) {
      await page.locator("#student-code").fill(source);
      await page.locator("#student-run").click();
      await expect(page.locator("#student-state")).toHaveAttribute(
        "data-state",
        "error",
        { timeout: 180_000 },
      );
      await expect(page.locator("#student-state")).toContainText(message);
      await expect(page.locator("#student-completed")).toHaveText("0");
    }
    await page
      .locator("#student-code")
      .fill("def recover(oracle) -> bytes:\n    while True:\n        pass\n");
    await page.locator("#student-run").click();
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-state",
      "error",
      { timeout: 180_000 },
    );
    await expect(page.locator("#student-state")).toContainText("time limit");
    await page
      .locator("#student-code")
      .fill('def recover(oracle) -> bytes:\n    return b""\n');
    await runBatch(page);
    await page
      .locator("#student-code")
      .fill(
        `# ${"x".repeat(9000)}\ndef recover(oracle) -> bytes:\n    return b""\n`,
      );
    await page.locator("#student-share").click();
    await expect(page.locator("#student-share-status")).toContainText(
      "too long to share as a link",
    );
  });

  test("misuse of the oracle ends the game with the kit's words, and bytearray works as in the kit", async ({
    page,
  }) => {
    await enter(page);
    const errorCases = [
      [
        "challenge-local",
        'def recover(oracle) -> bytes:\n    oracle.test(b"x" * 32)\n    return b""\n',
        messages.testNotMember,
      ],
      [
        "challenge-local",
        'def recover(oracle) -> bytes:\n    oracle.test("payroll")\n    return b""\n',
        messages.testNotBytes,
      ],
      [
        "challenge-local",
        'def recover(oracle) -> bytes:\n    oracle.info(None)\n    oracle.info(None)\n    return b""\n',
        messages.publicLimit,
      ],
      [
        "challenge-server",
        'def recover(oracle) -> bytes:\n    files = oracle.info(None)["dictionary"]\n    for c in files:\n        try:\n            oracle.test(c)\n        except Exception:\n            pass\n    return files[0]\n',
        messages.overBudget.replace("{budget}", "4").replace("{call}", "5"),
      ],
      [
        "challenge-local",
        'def recover(oracle) -> bytes:\n    return b"x"\n',
        messages.returnLength,
      ],
    ] as const;
    for (const [exercise, source, message] of errorCases) {
      await page.locator("#student-exercise").selectOption(exercise);
      await page.locator("#student-code").fill(source);
      await page.locator("#student-run").click();
      await expect(page.locator("#student-state")).toHaveAttribute(
        "data-state",
        "error",
        { timeout: 180_000 },
      );
      await expect(page.locator("#student-state")).toContainText(message);
      await expect(page.locator("#student-completed")).toHaveText("0");
      await expect(page.locator("#student-wins")).toHaveText("0");
    }
    await page.locator("#student-exercise").selectOption("challenge-local");
    await page
      .locator("#student-code")
      .fill(
        'def recover(oracle) -> bytes:\n    for c in oracle.info(None)["dictionary"]:\n        if oracle.test(bytearray(c))["status"] == "match":\n            return bytearray(c)\n    return b""\n',
      );
    expect(await runBatch(page, 10)).toBe(10);
  });

  test("runtime-load failure names the cause, links the kit, and recovers", async ({
    page,
  }) => {
    await page.route("**/pyodide/**", (route) =>
      route.fulfill({ status: 404, body: "gone" }),
    );
    await enter(page);
    await page.locator("#student-run").click();
    await expect(page.locator("#student-state")).toHaveAttribute(
      "data-state",
      "error",
      { timeout: 60_000 },
    );
    await expect(page.locator("#student-state")).toContainText(
      "Python could not be loaded",
    );
    await expect(page.locator("#student-python-fallback a")).toHaveAttribute(
      "href",
      "dedup-vault-python-kit.zip",
    );
    await page.unroute("**/pyodide/**");
    await loadWorked(page);
    expect(await runBatch(page)).toBe(10);
  });

  test("Share my solution stores code only in the fragment and never auto-runs it", async ({
    page,
    context,
  }) => {
    await enter(page);
    const source = 'def recover(oracle) -> bytes:\n    return b""\n';
    await page.locator("#student-code").fill(source);
    await page.locator("#student-share").click();
    const link = await page.locator("#student-share-link").inputValue();
    const url = new URL(link);
    expect(url.search).toBe("");
    expect(url.hash.startsWith("#share=")).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on("request", (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator("#student-code")).toHaveValue(source);
    await expect(second.locator("#student-share-status")).toContainText(
      "It has not been run",
    );
    await expect(second.locator("#student-attempted")).toHaveText("0");
    expect(requests.some((request) => request.includes("share="))).toBe(false);
    expect(requests.some((request) => request.includes("/pyodide/"))).toBe(
      false,
    );
  });
});

test("a reader who lands below the Challenge still gets its panel", async ({
  page,
}) => {
  // On a phone the reading list alone is taller than the screen, so the end of the page is well past the
  // Challenge. An observer reports only changes, so one that watched the Challenge alone stayed silent here.
  await page.setViewportSize({ width: 390, height: 600 });
  await page.goto(".");
  await expect(page.locator(".scripture-footer")).toBeAttached();
  await page.waitForLoadState("networkidle");
  await expect(page.locator("#student-code")).toHaveCount(0);
  const below = await page.evaluate(() => {
    document
      .querySelector(".scripture-footer")!
      .scrollIntoView({ block: "end", behavior: "instant" });
    return -document.querySelector("#challenge")!.getBoundingClientRect()
      .bottom;
  });
  expect(
    below,
    "the jump lands farther below the Challenge than its loading margin",
  ).toBeGreaterThan(0);
  await expect(page.locator("#student-code")).toHaveCount(1, {
    timeout: 60_000,
  });
});
