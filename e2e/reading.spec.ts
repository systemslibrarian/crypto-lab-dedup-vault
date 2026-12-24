import { expect, test } from "@playwright/test";

const LINKS = [
  [
    "doi:10.1109/ICDCS.2002.1022312",
    "https://doi.org/10.1109/ICDCS.2002.1022312",
  ],
  ["Official source (no DOI)", "https://eprint.iacr.org/2012/631"],
  ["Official source (no DOI)", "https://eprint.iacr.org/2013/429"],
  ["doi:10.1007/11761679_23", "https://doi.org/10.1007/11761679_23"],
  ["doi:10.1109/MSP.2010.187", "https://doi.org/10.1109/MSP.2010.187"],
  ["doi:10.1145/2046707.2046765", "https://doi.org/10.1145/2046707.2046765"],
  ["doi:10.17487/RFC9497", "https://doi.org/10.17487/RFC9497"],
  ["doi:10.1145/2664168.2664169", "https://doi.org/10.1145/2664168.2664169"],
] as const;

test("Further reading is visible outside main with pinned matching links", async ({
  page,
}) => {
  await page.goto(".");
  const section = page.locator("#further-reading");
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
  await expect(section.locator("li")).toHaveCount(LINKS.length);
});

test("Further reading remains visible when a Challenge deep link is active", async ({
  page,
}) => {
  await page.goto("./#challenge");
  await expect(page.locator("#student-code")).toBeVisible({
    timeout: 180_000,
  });
  await expect(page.locator("#further-reading")).toBeVisible();
  await expect(page.locator("#challenge")).toHaveAttribute(
    "data-runner-release",
    "2026.12.10.1",
  );
});

test("the page ends with Further reading, Related demos and the verse, and the old reading address still lands", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("./#lecture-reading");
  await expect(page).toHaveURL(/#further-reading$/);
  await expect(page.locator("#student-code")).toBeVisible({
    timeout: 180_000,
  });
  await expect(page.locator("#further-reading")).toBeInViewport();
  expect(
    await page
      .locator(".page-end")
      .evaluate((node) =>
        [...node.children].map((child) => child.id || child.className),
      ),
  ).toEqual(["further-reading", "related-demos", "scripture-footer"]);
});
