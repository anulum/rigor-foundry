// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — developer documentation of small real projects

/**
 * Run the documentation program on small TypeScript projects and read what it writes.
 * Every kind of fault has to end the program with an error, and none may leave a page behind.
 * @module
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

const editor = path.resolve(__dirname, "../../..");
const program = path.join(editor, "scripts", "build-api-docs.mjs");
const documented = "/** The width of a page in millimetres. */\nexport const width = 210;\n";

/** What one run of the program gave. */
interface Run {
  /** Exit code of the program. */
  status: number | null;
  /** Everything that it printed. */
  printed: string;
  /** Folder of the project. */
  project: string;
}

/**
 * Write a project, build its documentation and remove the project after the test.
 * @param context - The running test.
 * @param sources - Text of each source file by its path in the project.
 * @returns The exit code, the printed text and the folder.
 */
async function build(context: TestContext, sources: Record<string, string>): Promise<Run> {
  const project = await mkdtemp(path.join(tmpdir(), "rigor-editor-docs-"));
  context.after(async () => {
    await rm(project, { recursive: true, force: true });
  });
  const settings = {
    "tsconfig.json": {
      compilerOptions: { module: "NodeNext", rootDir: ".", strict: true, types: [] },
      include: ["src"],
    },
    "typedoc.json": {
      name: "Pages",
      out: "out/api",
      readme: "none",
      disableSources: true,
      validation: { notDocumented: true },
      requiredToBeDocumented: ["Variable"],
    },
  };
  const files = Object.entries(settings).map(([name, value]): [string, string] => [
    name,
    JSON.stringify(value),
  ]);
  for (const [name, text] of [...files, ...Object.entries(sources)]) {
    await mkdir(path.dirname(path.join(project, name)), { recursive: true });
    await writeFile(path.join(project, name), text, { flag: "wx" });
  }
  const run = spawnSync(process.execPath, [program], {
    cwd: project,
    encoding: "utf8",
    timeout: HANG_GUARD_MILLISECONDS,
    windowsHide: true,
  });
  return { status: run.status, printed: run.stdout + run.stderr, project };
}

void test("each file of the project gets a page under the name of its module", async (context) => {
  const run = await build(context, {
    "src/page.ts": documented,
    "src/paper/index.ts": documented.replace("page", "sheet"),
    "other/left-out.ts": "export const undocumented = 1;\n",
  });
  assert.equal(run.status, 0, run.printed);
  const pages = path.join(run.project, "out", "api");
  assert.match(
    await readFile(path.join(pages, "variables", "src_page.width.html"), "utf8"),
    /The width of a page in millimetres\./u,
  );
  assert.match(
    await readFile(path.join(pages, "variables", "src_paper.width.html"), "utf8"),
    /The width of a sheet in millimetres\./u,
  );
  assert.ok(!existsSync(path.join(pages, "modules", "other_left-out.html")));
});

for (const [name, sources, message] of [
  [
    "a wrong type",
    { "src/page.ts": `${documented}width.trim();\n` },
    /page\.ts\(3,7\): error TS2339/u,
  ],
  [
    "an export without a text",
    { "src/page.ts": "export const width = 210;\n" },
    /width.*documentation/u,
  ],
  ["a project without a source file", { "readme.txt": "empty" }, /No inputs were found/u],
  ["an output folder that cannot be made", { "src/page.ts": documented, out: "a file" }, /out/u],
] as const) {
  void test(`${name} ends the program with an error and without a page`, async (context) => {
    const run = await build(context, sources);
    assert.equal(run.status, 1, run.printed);
    assert.match(run.printed, message);
    assert.ok(!existsSync(path.join(run.project, "out", "api")));
  });
}
