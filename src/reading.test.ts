import { describe, expect, it } from "vitest";

import page from "../index.html?raw";
import readme from "../README.md?raw";
import main from "./main.ts?raw";
import { READING_DATA, READING_LIST, withReading } from "./reading";
import { EXHIBITS } from "./strip";

function generatedBlock(text: string): string {
  const start = text.indexOf("<!-- BEGIN GENERATED FURTHER READING -->");
  const end = text.indexOf("<!-- END GENERATED FURTHER READING -->");
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  return text.slice(start, end);
}

describe("Further reading data", () => {
  it("pins six DOIs and two official ePrint records", () => {
    expect(
      READING_LIST.map((record) => record.doi ?? record.officialSource),
    ).toEqual([
      "10.1109/ICDCS.2002.1022312",
      "https://eprint.iacr.org/2012/631",
      "https://eprint.iacr.org/2013/429",
      "10.1007/11761679_23",
      "10.1109/MSP.2010.187",
      "10.1145/2046707.2046765",
      "10.17487/RFC9497",
      "10.1145/2664168.2664169",
    ]);
    expect(READING_LIST.map((record) => record.catalogId)).toEqual([
      // The two entries without an id are not in the Master Catalog.
      undefined,
      "CL541",
      "CL317",
      "EP2006-0221",
      undefined,
      "EP2011-0207",
      "CL18902",
      "CL9749",
    ]);
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual([
      "2026-12-24",
      "2026-12-13",
      "2026-12-13",
      "2026-12-24",
      "2026-12-24",
      "2026-12-13",
      "2026-12-13",
      "2026-12-13",
    ]);
  });

  it("names real exhibits, keeps notes fraction-free and renders matching DOI text", () => {
    for (const { id } of EXHIBITS)
      expect(main.split(`<section id="${id}"`)).toHaveLength(2);
    const names = new Set<string>([
      ...EXHIBITS.map(({ title }) => title),
      ...Object.values(READING_DATA.labels),
    ]);
    const block = generatedBlock(page);
    expect(block).toContain(">Further reading</h2>");
    for (const record of READING_LIST) {
      for (const name of record.label.split(", ")) {
        expect(names.has(name), name).toBe(true);
        expect(record.note).toContain(`${name}: `);
      }
      expect(record.note).not.toMatch(/\b\d+\.\d+\b/);
      if (record.doi) {
        expect(block).toContain(`href="https://doi.org/${record.doi}"`);
        expect(block).toContain(`>doi:${record.doi}</a>`);
      } else {
        expect(block).toContain(`href="${record.officialSource}"`);
        expect(block).toContain(">Official source (no DOI)</a>");
      }
    }
  });

  it("keeps the README source list rendered from the same data", () => {
    const block = generatedBlock(readme);
    const items = READING_LIST.map((record) => {
      const link = record.doi
        ? `[doi:${record.doi}](https://doi.org/${record.doi})`
        : `[Official source (no DOI)](${record.officialSource})`;
      return `- **${record.label}.** ${record.citation} ${link}. ${record.note}`;
    });
    expect(block).toContain(items.join("\n"));
  });

  it("gives each Challenge card the citation, link and note sentence of its reading entries", () => {
    for (const id of ["challenge-local", "challenge-server"] as const) {
      const entries = READING_DATA.exhibits[id];
      const card = withReading(id, {
        construction: "",
        game: "",
        budget: "",
        predict: "",
      });
      expect(card.notes).toHaveLength(entries.length);
      expect(card.links).toHaveLength(entries.length);
      entries.forEach(({ paper, why }, index) => {
        const library = READING_DATA.papers[paper].library;
        const record = READING_LIST.find((item) => item.catalogId === library)!;
        expect(why).not.toMatch(/\b\d+\.\d+\b/);
        expect(card.notes![index]).toBe(`Read: ${record.citation} ${why}`);
        expect(card.links![index]!.href).toBe(
          record.doi ? `https://doi.org/${record.doi}` : record.officialSource,
        );
        expect(record.note).toContain(`${READING_DATA.labels[id]}: ${why}`);
      });
    }
  });
});
