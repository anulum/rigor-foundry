// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — refusals of the rules for the editor's modules

/**
 * Run dependency-cruiser with the settings of the editor on a small tree with the same names.
 * Each rule refuses the import that it is there for, and the tree without one passes.
 * @module
 */

import assert from "node:assert/strict";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { CommandExecutionFailure, runCli } from "../../src/cli.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

const EDITOR = path.resolve(__dirname, "../../..");
const SETTINGS = "dependency-cruiser.config.mjs";

/** Every kind of import that the layers allow. */
const ALLOWED = {
  "src/contracts.ts": "export {};\n",
  "src/store.ts": 'import "node:fs";\nimport "./contracts.js";\n',
  "src/cli.ts": 'import "./contracts.js";\nvoid import("./windowsAbi.js");\n',
  "src/windowsAbi.ts": "export {};\n",
  "src/windowsProcess.ts": 'import "./windowsAbi.js";\n',
  "src/extension.ts": 'import "vscode";\nimport "./store.js";\n',
  "src/treeView.ts": 'import "vscode";\n',
  "scripts/clean.mjs": 'import "node:fs";\n',
  "scripts/run-workspace-tests.mjs": 'import "../test/support/hangGuard.js";\n',
  "test/support/hangGuard.ts": "export {};\n",
} as const;

/** The rule that refuses an import, the module that holds it, and what it imports. */
const REFUSED: readonly (readonly [
  rule: string,
  module: keyof typeof ALLOWED,
  imported: string,
])[] = [
  ["no-circle", "src/windowsAbi.ts", "./windowsProcess.js"],
  ["resolvable", "src/store.ts", "./absent.js"],
  ["contracts-at-the-bottom", "src/contracts.ts", "./treeView.js"],
  ["host-at-the-edge", "src/store.ts", "vscode"],
  ["windows-on-demand", "src/extension.ts", "./windowsAbi.js"],
  ["shipped-alone", "src/store.ts", "../test/support/hangGuard.js"],
  ["shipped-alone", "src/store.ts", "../scripts/clean.mjs"],
  ["shipped-alone", "src/store.ts", "ignore"],
  ["tools-without-tests", "scripts/clean.mjs", "../test/support/hangGuard.js"],
];

/**
 * Hold a small tree to the settings of the editor.
 * @param root - New folder that receives the tree.
 * @param files - Text of each module, by its path in the editor.
 * @returns The names of the rules that refused an import, each once, or none.
 */
async function refusals(root: string, files: Readonly<Record<string, string>>): Promise<string[]> {
  for (const [name, text] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, name)), { recursive: true });
    await writeFile(path.join(root, name), text);
  }
  for (const name of [SETTINGS, "tsconfig.json", "package.json"])
    await cp(path.join(EDITOR, name), path.join(root, name));
  for (const name of ["@types/vscode", "ignore"])
    await cp(path.join(EDITOR, "node_modules", name), path.join(root, "node_modules", name), {
      recursive: true,
    });
  const program = path.join(EDITOR, "node_modules/dependency-cruiser/bin/dependency-cruiser.mjs");
  const args = [program, "--config", SETTINGS, "src", "test", "scripts"];
  const options = { cwd: root, timeoutMilliseconds: HANG_GUARD_MILLISECONDS };
  try {
    const { stdout } = await runCli(process.execPath, args, options);
    assert.match(
      stdout,
      /no dependency violations found \(12 modules, 10 dependencies cruised\)/u,
    );
    return [];
  } catch (error) {
    assert.ok(error instanceof CommandExecutionFailure, String(error));
    const named = error.output.stdout.matchAll(/^ {2}error ([\w-]+):/gmu);
    return [...new Set([...named].map((match) => String(match[1])))];
  }
}

void test("the layers allow what the editor does and refuse every other import", async (context) => {
  const allocation = await mkdtemp(path.join(tmpdir(), "rigor-editor-layers-"));
  context.after(async () => {
    await rm(allocation, { recursive: true, force: true });
  });
  assert.deepEqual(await refusals(path.join(allocation, "allowed"), ALLOWED), []);
  for (const [index, [rule, module, imported]] of REFUSED.entries()) {
    await context.test(`${rule}: ${module} imports ${imported}`, async () => {
      const text = `import ${JSON.stringify(imported)};\n${ALLOWED[module]}`;
      const files = { ...ALLOWED, [module]: text };
      assert.deepEqual(await refusals(path.join(allocation, String(index)), files), [rule]);
    });
  }
});
