// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — command lines, environments and paths for every text

/**
 * Try what becomes a command line, an environment or a path of the workspace with generated texts.
 * A run that fails prints the smallest input that fails, and the seed that repeats it.
 * @module
 */

import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import fc from "fast-check";
import { EvidenceRefusal } from "../../src/contracts.js";
import { resolveWorkspacePath } from "../../src/fileAccess.js";
import { commandLine, environmentBlock } from "../../src/windowsCommand.js";

/** Texts of single characters, among them many that quoting has to treat with care. */
const TEXT = fc.string({
  unit: fc.oneof(
    fc.constantFrom("\\", '"', " ", "\t", "a", "%", "^", "&"),
    fc.string({ unit: "binary", minLength: 1, maxLength: 1 }).filter((one) => one !== "\0"),
  ),
});

/**
 * Say what a part of a command line stands for.
 * @param part - One character, or backslashes with the quotation mark that may follow them.
 * @returns Half of the backslashes before a mark, and the mark itself after an odd number.
 */
function meaning(part: string): string {
  const slashes = part.length - 1;
  if (!part.endsWith('"')) return part;
  return "\\".repeat(Math.floor(slashes / 2)) + (slashes % 2 === 1 ? '"' : "");
}

/**
 * Read a command line as the C runtime of Windows does for every word after the first.
 *
 * Two backslashes before a quotation mark are one, and a single one before it takes the mark
 * literally. Everywhere else a backslash is itself. A mark opens and closes a quoted part, in
 * which blanks separate nothing.
 * @param line - Command line without the program and without the closing NUL.
 * @returns The arguments that the program receives.
 */
function received(line: string): string[] {
  const words: string[] = [];
  let word: string | undefined;
  let quoted = false;
  for (const [part] of line.matchAll(/\\*"|\\+|[^\\"]/gu)) {
    const blank = !quoted && /^[ \t]$/u.test(part);
    if (blank && word !== undefined) words.push(word);
    word = blank ? undefined : (word ?? "") + meaning(part);
    if (part.endsWith('"') && part.length % 2 === 1) quoted = !quoted;
  }
  assert.equal(quoted, false, "the last quoted part is closed");
  return word === undefined ? words : [...words, word];
}

void test("a program receives every argument as it was given", async () => {
  assert.deepEqual(received(""), []);
  assert.deepEqual(received('a "b c" d\\e "f\\\\" "\\"" ""'), [
    "a",
    "b c",
    "d\\e",
    "f\\",
    '"',
    "",
  ]);
  await fc.assert(
    fc.property(fc.array(TEXT), (words) => {
      const line = commandLine(["p.exe", ...words]).toString("utf16le");
      assert.ok(line.startsWith('"p.exe"') && line.endsWith("\0"));
      assert.deepEqual(received(line.slice(7, -1)), words);
    }),
  );
});

void test("a block holds every variable once, in the order of Windows", async () => {
  const name = TEXT.filter((text) => text !== "" && !text.includes("="));
  const variables = fc.uniqueArray(fc.tuple(name, TEXT), {
    selector: ([key]) => key.toUpperCase(),
  });
  await fc.assert(
    fc.property(variables, (entries) => {
      const block = environmentBlock(Object.fromEntries(entries)).toString("utf16le");
      assert.ok(block.endsWith("\0\0"));
      const held = block.slice(0, -2).split("\0");
      const order = entries.map(([key, value]) => [key.toUpperCase(), `${key}=${value}`] as const);
      order.sort(([left], [right]) => (left < right ? -1 : 1));
      assert.deepEqual(held, entries.length === 0 ? [""] : order.map(([, entry]) => entry));
    }),
    { examples: [[[]]] },
  );
});

void test("a configured path stays in the workspace or is refused", async () => {
  const root = path.resolve("workspace");
  const part = fc.oneof(fc.constantFrom("..", ".", "", "C:", "\\", "~"), TEXT);
  await fc.assert(
    fc.property(
      fc.array(part).map((parts) => parts.join("/")),
      (configured) => {
        let resolved: string;
        try {
          resolved = resolveWorkspacePath(root, configured);
        } catch (error) {
          assert.ok(error instanceof EvidenceRefusal);
          return;
        }
        assert.ok(resolved === root || resolved.startsWith(root + path.sep), resolved);
      },
    ),
    { examples: [["."], ["a/b"], ["../a"]] },
  );
});
