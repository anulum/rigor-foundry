// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — ceilings for the older functions above the limit of complexity

/**
 * Hold every function above the limit of the lint to the complexity that it has today.
 * `eslint-suppressions.json` counts these functions in each file and says nothing of their height.
 * @module
 */

import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { ESLint } from "eslint";
import tseslint from "typescript-eslint";

const EDITOR = path.resolve(__dirname, "../../..");

/** The limit for a function, the same as in `eslint.config.mjs`. */
const LIMIT = 10;

/** Each older function above the limit. A value may only fall, and no line may be added. */
const CEILINGS: readonly string[] = [
  "scripts/editor-coverage.mjs fixtureAliases 11",
  "scripts/editor-coverage.mjs relocateEditorV8 16",
  "scripts/editor-coverage.mjs stageEditorCoverage 14",
  "scripts/editor-evidence.mjs collectHostEvidence 24",
  "scripts/npm-audit-gate.mjs judgeAudit 31",
  "scripts/npm-audit-gate.mjs lockFailures 12",
  "scripts/npm-audit-gate.mjs parseWaivers 25",
  "src/extension.ts candidateFromNode 11",
  "src/fileAccess.ts readBoundedJsonWithDigest 27",
  "src/treeView.ts getTreeItem 12",
  "src/windowsCommand.ts executablePath 16",
  "src/windowsEvidence.ts onOutput 20",
  "src/windowsEvidence.ts validateWindowsPair 22",
  "src/windowsProcess.ts runWindowsCommand 68",
  "src/windowsResources.ts open 11",
  "src/windowsWorker.ts cleanupPair 14",
  "src/windowsWorker.ts validatePair 14",
  "test/suite/cli.test.ts testValidationRaces 27",
  "test/suite/commandOutput.test.ts testCommandOutput 18",
  "test/unit/developmentCommands.test.ts without a name 11",
  "test/unit/editorCoverageMetadata.test.ts without a name 18",
  "test/unit/launchers.test.ts without a name 18",
  "test/unit/windowsNativeAsset.test.ts without a name 19",
];

/**
 * Measure the functions of some files, or of a text, whatever a comment in them switches off.
 * @param files - Patterns of the files below the folder of the editor, or the name of the text.
 * @param text - Text to measure in place of the files.
 * @returns File, name and complexity of each function above the limit, sorted.
 */
async function above(files: readonly string[], text?: string): Promise<string[]> {
  const eslint = new ESLint({
    allowInlineConfig: false,
    cwd: EDITOR,
    overrideConfigFile: true,
    overrideConfig: {
      files: ["**/*.ts", "**/*.mjs"],
      languageOptions: { parser: tseslint.parser },
      rules: { complexity: ["error", LIMIT] },
    },
  });
  const results =
    text === undefined
      ? await eslint.lintFiles([...files])
      : await eslint.lintText(text, { filePath: path.join(EDITOR, ...files) });
  return results
    .flatMap(({ filePath, messages }) =>
      messages.map(({ message }) => {
        const found = /^(.*) has a complexity of (\d+)\. /u.exec(message);
        assert.ok(found, message);
        const name = /'(.+)'/u.exec(String(found[1]))?.[1] ?? "without a name";
        const file = path.relative(EDITOR, filePath).replaceAll("\\", "/");
        return `${file} ${name} ${String(found[2])}`;
      }),
    )
    .sort();
}

void test("the older functions above the limit keep the complexity that they have", async () => {
  assert.deepEqual(await above(["src", "scripts", "test", "*.config.mjs"]), CEILINGS);
});

void test("a comment hides no function, and one at the limit passes", async () => {
  const branches = (count: number): string => "  if (n) return 1;\n".repeat(count);
  const written = (count: number): string =>
    `/* eslint complexity: "off" */\nexport function f(n) {\n${branches(count)}}\n`;
  const file = "src/written.ts";
  assert.deepEqual(await above([file], written(LIMIT - 1)), []);
  assert.deepEqual(await above([file], written(LIMIT)), [`${file} f ${String(LIMIT + 1)}`]);
});
