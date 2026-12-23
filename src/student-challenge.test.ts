import { describe, expect, it } from "vitest";

import kitReadme from "../python/README.md?raw";
import { exercises } from "./student-challenge";

/** The success rates that the exercise cards ask the student to predict. */
const ANSWERS =
  /\b(?:1|one|3|three|4|four)(?: games?)? in (?:8|eight)\b|\b(?:3|three|4|four) of (?:8|eight)\b|\b12\.5|\b37\.5|\b50 ?%|\b100 ?%|(?:wins|finds it in) every game/i;

describe("Challenge text shown before a run", () => {
  it("asks for the success rates and gives them only in the solution", () => {
    expect(exercises).toHaveLength(2);
    for (const { label, description, metric, card, worked } of exercises) {
      const shown = JSON.stringify({ label, description, metric, card });
      expect(shown).not.toMatch(ANSWERS);
      expect(card?.predict).toMatch(/\?$/);
      expect(worked?.prediction).toMatch(ANSWERS);
    }
    expect(kitReadme).not.toMatch(ANSWERS);
  });
});
