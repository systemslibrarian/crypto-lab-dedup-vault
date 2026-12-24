import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from "crypto-lab-hidden-bit/experiments";

import readingList from "./reading.json";

/** One record of src/reading.json, the page's Further reading list. That list
 * is written into index.html and README.md by scripts/reading-sync.mjs
 * (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  /** Left out when the paper is not in the Master Catalog. */
  readonly catalogId?: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge cards point at these sources from inside their own panel: the
 * Further reading entry with this DOI (or official source), under the short
 * name the card's link shows. */
function paperFromList(key: string, short: string): ReadingPaper {
  const record = READING_LIST.find(
    (entry) => (entry.doi ?? entry.officialSource) === key,
  );
  if (!record)
    throw new Error(
      `A Challenge card cites ${key}, which is not in src/reading.json.`,
    );
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ""),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exercise id to the Further reading entries its card cites, with the card's
 * own sentence. The same sentences close those entries' notes in
 * src/reading.json, each after its exercise's label. */
export const READING_DATA = {
  papers: {
    mle: paperFromList(
      "https://eprint.iacr.org/2012/631",
      "Bellare, Keelveedhi and Ristenpart (2012)",
    ),
    dupless: paperFromList(
      "https://eprint.iacr.org/2013/429",
      "Bellare, Keelveedhi and Ristenpart (2013)",
    ),
    voprf: paperFromList("10.17487/RFC9497", "RFC 9497 (2023)"),
  },
  exhibits: {
    "challenge-local": [
      {
        paper: "mle",
        why: "Defines message-locked encryption, where the key is computed from the message itself. So anyone can check each file of a short public list offline.",
      },
    ],
    "challenge-server": [
      {
        paper: "dupless",
        why: "Gets each file key from a key server through an oblivious PRF, so every guess needs the server's help.",
      },
      {
        paper: "voprf",
        why: "Defines the VOPRF that the key server runs in this game. The game limits how many VOPRF answers you get.",
      },
    ],
  },
  labels: {
    "challenge-local": "Challenge: local MLE",
    "challenge-server": "Challenge: server-aided",
  },
} as const satisfies ReadingData;

export function withReading(
  id: keyof typeof READING_DATA.exhibits,
  card: StudentExerciseCard,
): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}
