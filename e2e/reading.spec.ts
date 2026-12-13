import { expect, test } from "@playwright/test";

const LINKS = [
  ["Official source (no DOI)", "https://eprint.iacr.org/2012/631"],
  ["Official source (no DOI)", "https://eprint.iacr.org/2013/429"],
  ["doi:10.1145/2046707.2046765", "https://doi.org/10.1145/2046707.2046765"],
  ["doi:10.17487/RFC9497", "https://doi.org/10.17487/RFC9497"],
  ["doi:10.1145/2664168.2664169", "https://doi.org/10.1145/2664168.2664169"],
] as const;

test("Further reading is visible outside main with pinned matching links", async ({
  page,
}) => {
  await page.goto(".");
  const section = page.locator("#lecture-reading");
  await expect(
    section.getByRole("heading", { name: "Further reading" }),
  ).toBeVisible();
  expect(await section.evaluate((node) => node.closest("main") === null)).toBe(
    true,
  );
  const links = section.locator("a");
  await expect(links).toHaveCount(LINKS.length);
  for (let index = 0; index < LINKS.length; index += 1) {
    await expect(links.nth(index)).toHaveText(LINKS[index]![0]);
    await expect(links.nth(index)).toHaveAttribute("href", LINKS[index]![1]);
  }
  await expect(section.locator("[data-paper-id]")).toHaveCount(LINKS.length);
});

test("Further reading remains visible when a Challenge deep link is active", async ({
  page,
}) => {
  await page.goto("./#challenge");
  await expect(page.locator("#student-code")).toBeVisible({
    timeout: 180_000,
  });
  await expect(page.locator("#lecture-reading")).toBeVisible();
  await expect(page.locator("#lecture-reading .reading-list")).toHaveAttribute(
    "data-component-release",
    "2026.12.10.1",
  );
});
