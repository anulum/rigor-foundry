// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — real child environment configuration tests

/**
 * Exercise local defaults and explicit overrides in real child process environments.
 */
import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { runCli } from "../../src/cli.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

void test("editor consumers preserve unset defaults, explicit paths and empty overrides", async () => {
  const editor = path.resolve(__dirname, "../../..");
  const module = pathToFileURL(
    path.join(editor, "out/scripts/editor-runtime-environment.mjs"),
  ).href;
  const program = `import {editorRuntimeEnvironment} from ${JSON.stringify(module)};
    process.stdout.write(JSON.stringify(editorRuntimeEnvironment(process.argv[1], process.env)));`;
  const defaults = { sourceRoot: path.resolve(editor, "../.."), cli: "rigor", code: "code" };
  const overrides = {
    sourceRoot: path.resolve(editor, "../.."),
    cli: process.execPath,
    code: process.execPath,
  };
  for (const expected of [defaults, overrides, { sourceRoot: "", cli: "", code: "" }]) {
    const environment = { ...process.env };
    for (const key of ["RIGOR_FOUNDRY_SOURCE_ROOT", "RIGOR_FOUNDRY_CLI", "VSCODE_EXECUTABLE"])
      Reflect.deleteProperty(environment, key);
    if (expected !== defaults) {
      environment["RIGOR_FOUNDRY_SOURCE_ROOT"] = expected.sourceRoot;
      environment["RIGOR_FOUNDRY_CLI"] = expected.cli;
      environment["VSCODE_EXECUTABLE"] = expected.code;
    }
    const actual = await runCli(process.execPath, ["--input-type=module", "-e", program, editor], {
      cwd: editor,
      timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
      environment,
    });
    assert.equal(actual.stderr, "");
    assert.deepEqual(JSON.parse(actual.stdout), expected);
  }
});
