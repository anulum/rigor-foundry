// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — coverage kept out of an ended child

/**
 * Start real Node processes under coverage and read what their own children receive.
 * @module
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

/** Print what one child sees as NODE_V8_COVERAGE and as another variable, and its number. */
const CHILD =
  "[process.env.NODE_V8_COVERAGE ?? 'absent', process.env.RIGOR_CHILD_FIXTURE, process.pid].join('\\n')";

/** Start that child from a process under coverage; the arguments are module, child, choice. */
const PARENT = [
  "const [helper, child, choice] = process.argv.slice(1);",
  "const { execFileSync } = await import('node:child_process');",
  "const { environmentWithoutCoverage } = await import(helper);",
  "const env = choice === 'inherited' ? process.env : environmentWithoutCoverage();",
  "process.stdout.write(execFileSync(process.execPath, ['-p', child], { env }));",
].join("\n");

for (const choice of ["inherited", "without coverage"]) {
  void test("a child of a process under coverage: " + choice, async (context) => {
    const coverage = await mkdtemp(path.join(tmpdir(), "rigor-child-environment-"));
    context.after(async () => {
      await rm(coverage, { recursive: true, force: true });
    });
    const helper = pathToFileURL(path.join(__dirname, "../support/childEnvironment.js")).href;
    const [seen, other, pid] = execFileSync(
      process.execPath,
      ["--input-type=module", "-e", PARENT, helper, CHILD, choice],
      {
        env: { ...process.env, NODE_V8_COVERAGE: coverage, RIGOR_CHILD_FIXTURE: "kept" },
        encoding: "utf8",
      },
    ).split("\n");
    assert.ok(pid !== undefined);
    const written = (await readdir(coverage)).some((name) => name.startsWith(`coverage-${pid}-`));
    assert.deepEqual(
      [seen, other, written],
      choice === "inherited" ? [coverage, "kept", true] : ["absent", "kept", false],
    );
  });
}
