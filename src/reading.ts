import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from "crypto-lab-hidden-bit/experiments";

/** Relevant sections were read from the Master Catalog copies. Registry or
 * official-record metadata was verified on 13 December 2026. */
export const READING_DATA = {
  papers: {
    mle: {
      url: "https://eprint.iacr.org/2012/631",
      cite: "Mihir Bellare, Sriram Keelveedhi and Thomas Ristenpart, “Message-Locked Encryption and Secure Deduplication,” IACR Cryptology ePrint Archive, Report 2012/631, 2012",
      short: "Bellare, Keelveedhi and Ristenpart (2012)",
      library: "CL541",
      checkedUtc: "2026-12-13",
    },
    dupless: {
      url: "https://eprint.iacr.org/2013/429",
      cite: "Mihir Bellare, Sriram Keelveedhi and Thomas Ristenpart, “DupLESS: Server-Aided Encryption for Deduplicated Storage,” IACR Cryptology ePrint Archive, Report 2013/429, 2013",
      short: "Bellare, Keelveedhi and Ristenpart (2013)",
      library: "CL317",
      checkedUtc: "2026-12-13",
    },
    ownership: {
      doi: "10.1145/2046707.2046765",
      cite: "Shai Halevi, Danny Harnik, Benny Pinkas and Alexandra Shulman-Peleg, “Proofs of ownership in remote storage systems,” Proceedings of the 18th ACM Conference on Computer and Communications Security, 2011, pp. 491–500",
      short: "Halevi et al. (2011)",
      library: "EP2011-0207",
      checkedUtc: "2026-12-13",
    },
    voprf: {
      doi: "10.17487/RFC9497",
      cite: "A. Davidson, A. Faz-Hernandez, N. Sullivan and C. A. Wood, “Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups,” RFC 9497, 2023",
      short: "RFC 9497 (2023)",
      library: "CL18902",
      checkedUtc: "2026-12-13",
    },
    distributed: {
      doi: "10.1145/2664168.2664169",
      cite: "Yitao Duan, “Distributed Key Generation for Encrypted Deduplication,” Proceedings of the 6th ACM Workshop on Cloud Computing Security, 2014, pp. 57–68",
      short: "Duan (2014)",
      library: "CL9749",
      checkedUtc: "2026-12-13",
    },
  },
  exhibits: {
    "exhibit-1-heading": [
      {
        paper: "mle",
        why: "Definitions one through four and the security discussion separate message equality from the broader side information a deduplicating service exposes.",
      },
    ],
    "exhibit-2-heading": [
      {
        paper: "dupless",
        why: "Sections three through five introduce the server-aided dictionary boundary and its rate-limiting assumptions.",
      },
      {
        paper: "voprf",
        why: "Sections two, three and four define the VOPRF messages and proof verification used by this lab’s modern adaptation.",
      },
    ],
    "exhibit-4-heading": [
      {
        paper: "ownership",
        why: "Sections three through five distinguish a proof-of-ownership protocol from a short identifier or an authorization grant.",
      },
    ],
    "exhibit-5-heading": [
      {
        paper: "distributed",
        why: "Sections three through five move trust across multiple key servers while retaining a stated threshold and compromise model.",
      },
    ],
    "challenge-local": [
      {
        paper: "mle",
        why: "The deterministic MLE formulation explains why every member of a public low-entropy dictionary can be checked offline.",
      },
    ],
    "challenge-server": [
      {
        paper: "dupless",
        why: "The server-aided construction motivates moving guesses online without claiming that a finite budget proves secrecy.",
      },
      {
        paper: "voprf",
        why: "The VOPRF core supplies the authoritative browser evaluation while the exercise measures the surrounding request budget.",
      },
    ],
  },
  labels: {
    "exhibit-1-heading": "Equal-file comparison",
    "exhibit-2-heading": "Dictionary pressure",
    "exhibit-4-heading": "Possession and lifecycle boundaries",
    "exhibit-5-heading": "Construction and limits",
    "challenge-local": "Challenge: local MLE",
    "challenge-server": "Challenge: server-aided",
  },
} as const satisfies ReadingData;

export function withReading(
  id: string,
  card: StudentExerciseCard,
): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
