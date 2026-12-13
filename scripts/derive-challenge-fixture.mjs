/** Independent standard-library derivation of the committed local-MLE fixture. */
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";

const publicParameter = Buffer.from([
  0x44, 0x65, 0x64, 0x75, 0x70, 0x20, 0x56, 0x61, 0x75, 0x6c, 0x74, 0x20, 0x76,
  0x31, 0x00, 0x01,
]);
const dictionary = [
  "payroll closes friday at 17:00",
  "payroll closes friday at 18:00",
  "benefits roster spring 2027",
  "student aid roster spring 2027",
  "faculty salaries final 2026",
  "faculty salaries draft 2026",
  "campus budget approved 2027",
  "campus budget proposed 2027",
].map((text) => text.padEnd(32, " "));
if (dictionary.some((candidate) => Buffer.byteLength(candidate) !== 32)) {
  throw new Error("every challenge candidate must be exactly 32 UTF-8 bytes");
}
const localTargetIndex = 5;
const target = Buffer.from(dictionary[localTargetIndex], "utf8");
const fixture = {
  publicParameterHex: publicParameter.toString("hex"),
  dictionary,
  localTargetIndex,
  localDataKeyHex: createHash("sha256")
    .update(publicParameter)
    .update(target)
    .digest("hex")
    .slice(0, 32),
  localStatuses: dictionary.map((_candidate, index) =>
    index === localTargetIndex ? "match" : "no-match",
  ),
  serverBudget: 3,
};
const directory = new URL("../python/fixtures/", import.meta.url);
mkdirSync(directory, { recursive: true });
writeFileSync(
  new URL("dictionary-game.json", directory),
  `${JSON.stringify(fixture, null, 2)}\n`,
);
console.info(JSON.stringify(fixture, null, 2));
