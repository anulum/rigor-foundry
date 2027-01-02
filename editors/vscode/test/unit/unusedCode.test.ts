// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — refusals of the check for unused files, exports and packages

/**
 * Run Knip with the settings and the command of the editor on a small tree with the same folders.
 * Each kind of unused code fails, and the tree without any passes.
 * @module
 */

import assert from "node:assert/strict";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { CommandExecutionFailure, runCli } from "../../src/cli.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

const EDITOR = path.resolve(__dirname, "../../..");

/** A small editor in which everything is used. */
const USED = {
  "package.json": '{"name": "small", "version": "1.0.0", "main": "./out/src/extension.js"}\n',
  "src/extension.ts": 'import { read } from "./store.js";\nread();\n',
  "src/store.ts": "export function read(): void {}\n",
  "src/windowsWorker.ts": "export {};\n",
  "scripts/clean.mjs": 'import "node:fs";\n',
  "test/suite/index.ts": "export {};\n",
  "test/unit/store.test.ts": 'import { read } from "../../src/store.js";\nread();\n',
} as const;

/** What is unused, the file that holds it, its text, and the words of the refusal. */
const UNUSED: readonly (readonly [what: string, file: string, text: string, said: RegExp])[] = [
  ["a module that nothing imports", "src/old.ts", "export {};\n", /^src\/old\.ts/mu],
  [
    "an export that nothing imports",
    "src/store.ts",
    `${USED["src/store.ts"]}export function write(): void {}\n`,
    /^write .*src\/store\.ts:2:17/mu,
  ],
  [
    "an export that only a test imports",
    "test/unit/store.test.ts",
    'import { read, write } from "../../src/store.js";\nread();\nwrite();\n',
    /^write .*src\/store\.ts:2:17/mu,
  ],
  [
    "a package that is not declared",
    "scripts/clean.mjs",
    'import "prettier";\n',
    /^prettier .*scripts\/clean\.mjs/mu,
  ],
  [
    "a declared package that nothing imports",
    "package.json",
    USED["package.json"].replace("}", ', "devDependencies": {"ignore": "7.0.0"}}'),
    /^ignore .*package\.json/mu,
  ],
  [
    "a setting that names no file",
    "knip.json",
    '{"entry": ["src/windowsWorker.ts!", "scripts/*.mjs", "test/**/*.ts", "old/*.ts"]}\n',
    /^old\/\*\.ts .*knip\.json/mu,
  ],
];

/**
 * Hold a small tree to the settings of the editor, in both ways of its command.
 * @param root - New folder that receives the tree.
 * @param files - Text of each file, by its path in the editor.
 * @returns The word "refused" and what Knip printed, or nothing when both ways passed.
 */
async function refusal(root: string, files: Readonly<Record<string, string>>): Promise<string> {
  await mkdir(root);
  for (const name of ["knip.env", "knip.json", "tsconfig.json"])
    await cp(path.join(EDITOR, name), path.join(root, name));
  for (const [name, text] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, name)), { recursive: true });
    await writeFile(path.join(root, name), text);
  }
  const program = "node_modules/knip/bin/knip.js";
  const own = JSON.parse(await readFile(path.join(EDITOR, "package.json"), "utf8")) as {
    readonly scripts: { readonly unused: string };
  };
  const ways = own.scripts.unused.split(" && ").map((way) => way.split(" "));
  assert.equal(ways.length, 2);
  const options = { cwd: root, timeoutMilliseconds: HANG_GUARD_MILLISECONDS };
  try {
    for (const [node, settings = "", knip, ...way] of ways) {
      assert.deepEqual([node, knip], ["node", program]);
      const args = [settings, path.join(EDITOR, program), ...way];
      // Windows backs every byte that a program reserves, so Linux grants no more here either.
      if (process.platform === "linux")
        await runCli("/usr/bin/prlimit", ["--as=4294967296", process.execPath, ...args], options);
      else await runCli(process.execPath, args, options);
    }
    return "";
  } catch (error) {
    assert.ok(error instanceof CommandExecutionFailure, String(error));
    return `refused\n${error.output.stdout}${error.output.stderr}`;
  }
}

void test("nothing of the editor may stay without a use", async (context) => {
  const allocation = await mkdtemp(path.join(tmpdir(), "rigor-editor-unused-"));
  context.after(async () => {
    await rm(allocation, { recursive: true, force: true });
  });
  assert.equal(await refusal(path.join(allocation, "used"), USED), "");
  for (const [index, [what, file, text, said]] of UNUSED.entries()) {
    await context.test(what, async () => {
      const written = file.startsWith("test/") ? { "src/store.ts": String(UNUSED[1]?.[2]) } : {};
      const files = { ...USED, ...written, [file]: text };
      assert.match(await refusal(path.join(allocation, String(index)), files), said);
    });
  }
});
