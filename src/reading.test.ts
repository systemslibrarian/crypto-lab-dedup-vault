import { describe, expect, it } from "vitest";

import readme from "../README.md?raw";
import { readingMarkdown } from "crypto-lab-hidden-bit/experiments";
import { READING_DATA, readingSectionMarkup } from "./reading";

describe("Further reading data", () => {
  it("pins three Crossref DOIs and two official ePrint records", () => {
    expect(
      Object.values(READING_DATA.papers).map((paper) =>
        "doi" in paper ? paper.doi : paper.url,
      ),
    ).toEqual([
      "https://eprint.iacr.org/2012/631",
      "https://eprint.iacr.org/2013/429",
      "10.1145/2046707.2046765",
      "10.17487/RFC9497",
      "10.1145/2664168.2664169",
    ]);
  });

  it("names real exhibit ids, keeps notes fraction-free and renders matching DOI text", () => {
    const ids = new Set([
      "exhibit-1-heading",
      "exhibit-2-heading",
      "exhibit-4-heading",
      "exhibit-5-heading",
      "challenge-local",
      "challenge-server",
    ]);
    for (const [id, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(ids.has(id), id).toBe(true);
      for (const entry of entries)
        expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
    }
    const markup = readingSectionMarkup();
    expect(markup).toContain(">Further reading</h2>");
    for (const paper of Object.values(READING_DATA.papers)) {
      if ("doi" in paper) {
        expect(markup).toContain(`href="https://doi.org/${paper.doi}"`);
        expect(markup).toContain(`>doi:${paper.doi}</a>`);
      } else {
        expect(markup).toContain(`href="${paper.url}"`);
        expect(markup).toContain(">Official source (no DOI)</a>");
      }
    }
  });

  it("keeps the README source list rendered from the same data", () => {
    expect(readme).toContain(readingMarkdown(READING_DATA).trim());
  });
});
