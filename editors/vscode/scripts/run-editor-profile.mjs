// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — required actual supported editor host producer

/**
 * Execute the complete maintained checks and real host journeys on one admitted CI profile.
 * Retain original process streams, actual application observations and unmodified V8 files.
 * @module
 */

import assert from "node:assert/strict";
import { mkdir, readdir, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { collectHostEvidence, runRetainedCommand } from "./editor-evidence.mjs";
import { nativeInputs } from "./native-artifact-inputs.mjs";
import {
  editorInputs,
  githubIdentity,
  hostCliScript,
  hostProfiles,
} from "./editor-profile-inputs.mjs";

const editor = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const identity = githubIdentity(editor);
assert.equal(process.env["GITHUB_JOB"], "vscode-host");
const [version, output] = process.argv.slice(2);
assert.ok(version && output, "expected supported version and owned evidence directory");
const profile = (await hostProfiles(editor)).find(
  (item) => item["version"] === version && item["platform"] === process.platform,
);
assert.ok(profile, "unsupported editor host profile");
assert.equal(process.arch, "x64");
const directory = path.resolve(output);
assert.ok(!directory.startsWith(editor + path.sep));
await mkdir(directory, { recursive: true });
const code = process.env["VSCODE_EXECUTABLE"];
assert.ok(code, "actual installed VS Code executable is required");
const coverage = process.env["NODE_V8_COVERAGE"];
assert.ok(coverage, "actual V8 coverage directory is required");
assert.equal(path.resolve(coverage), path.join(directory, "v8"));
const before = await editorInputs(editor);
const native = await nativeInputs(editor, editor);
const npm =
  process.platform === "win32"
    ? path.join(path.dirname(process.execPath), "node_modules/npm/bin/npm-cli.js")
    : path.resolve(path.dirname(process.execPath), "../lib/node_modules/npm/bin/npm-cli.js");
/** @type {{name: string, executable: string, args: string[], status: number}[]} Actual closed processes. */
const commands = [];

/**
 * Run one real required command and retain both streams before propagating its failure.
 * @param {string} name - Stable declared phase name.
 * @param {string} executable - Actual executable, never a shell substitute.
 * @param {string[]} args - Literal public command arguments.
 * @param {Record<string, string | undefined>} [environment] - Child-only environment for the actual application CLI.
 * @returns {Promise<string>} Original stdout from a successful closed process.
 */
async function run(name, executable, args, environment = process.env) {
  const result = await runRetainedCommand(directory, name, executable, args, {
    cwd: editor,
    timeoutMilliseconds: 600000,
    maximumOutputBytes: 16777216,
    environment,
  });
  commands.push({ name, executable, args, status: 0 });
  return result.stdout;
}

const installed = (
  await run("host-version", code, [await hostCliScript(code, profile), "--version"], {
    ...process.env,
    VSCODE_DEV: "",
    ELECTRON_RUN_AS_NODE: "1",
  })
)
  .trim()
  .split(/\r?\n/u);
assert.equal(installed[0], profile["version"]);
assert.equal(installed[1], profile["commit"]);
assert.equal(installed[2], "x64");
await run("check", process.execPath, [npm, "run", "check"]);
if (process.platform === "linux")
  await run("linux-filesystem", process.execPath, [npm, "run", "test:linux-filesystem"]);
await run("workspace-host", process.execPath, [
  path.join(editor, "scripts/run-workspace-tests.mjs"),
]);
await run("single-host", process.execPath, [
  path.join(editor, "scripts/run-integration-tests.mjs"),
]);
const workbenchFiles = (await readdir(path.join(editor, "out/test/integration")))
  .filter((name) => name.endsWith(".test.js"))
  .sort()
  .map((name) => path.join(editor, "out/test/integration", name));
assert.ok(workbenchFiles.length > 0, "all maintained workbench test files are required");
await run("workbench", process.execPath, ["--test", "--test-concurrency=1", ...workbenchFiles]);
const hosts = await collectHostEvidence(
  path.join(editor, "out/fixtures"),
  directory,
  version,
  process.platform,
);
assert.deepEqual(hosts.map((host) => host["kind"]).sort(), ["single", "workspace"]);
const inputs = await editorInputs(editor);
assert.deepEqual(inputs.sources, before.sources, "source changed during supported host execution");
assert.deepEqual(await nativeInputs(editor, editor), native);
assert.deepEqual(githubIdentity(editor), identity);
await writeFile(
  path.join(directory, "profile.json"),
  JSON.stringify(
    {
      schema: 1,
      kind: "supported-host",
      identity,
      profile: profile["id"],
      definition: profile,
      editorUri: pathToFileURL(editor + path.sep).href,
      node: process.version,
      inputs,
      native,
      commands,
      hosts,
      resources: {
        platform: process.platform,
        architecture: process.arch,
        memoryBytes: os.totalmem(),
        availableThreads: os.availableParallelism(),
      },
    },
    null,
    2,
  ) + "\n",
  { flag: "wx" },
);
