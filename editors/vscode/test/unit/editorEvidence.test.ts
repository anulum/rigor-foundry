// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — real command and filesystem evidence tests

/**
 * Assert original real process streams and filesystem refusals through the shared producer boundary.
 * No fixture claims to be an admitted editor host or native binding.
 */
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { CommandExecutionFailure } from "../../src/cli.js";
import {
  collectHostEvidence,
  requireHostCompletion,
  runRetainedCommand,
} from "../../scripts/editor-evidence.mjs";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

void test("retains successful and failed real command streams without replacing the failure", async (context) => {
  const directory = await mkdtemp(path.join(tmpdir(), "rigor-editor-command-"));
  context.after(async () => {
    await rm(directory, { recursive: true, force: true });
  });
  const options = { cwd: directory, timeoutMilliseconds: HANG_GUARD_MILLISECONDS };
  const args: [string, string] = [
    "-e",
    "process.stdout.write('actual stdout'); process.stderr.write('actual stderr');",
  ];
  const success = await runRetainedCommand(directory, "success", process.execPath, args, options);
  assert.deepEqual(success, { stdout: "actual stdout", stderr: "actual stderr" });
  assert.equal(await readFile(path.join(directory, "success.stdout"), "utf8"), success.stdout);
  assert.equal(await readFile(path.join(directory, "success.stderr"), "utf8"), success.stderr);
  assert.deepEqual(JSON.parse(await readFile(path.join(directory, "success.argv.json"), "utf8")), {
    executable: process.execPath,
    args,
    cwd: directory,
  });
  const failing = [...args.slice(0, 1), args[1] + " process.exitCode = 7;"];
  await assert.rejects(
    runRetainedCommand(directory, "failed", process.execPath, failing, options),
    (error: unknown): boolean => {
      assert.ok(error instanceof CommandExecutionFailure);
      assert.deepEqual(error.output, success);
      assert.match(error.message, /exit code 7/u);
      return true;
    },
  );
  assert.equal(await readFile(path.join(directory, "failed.stdout"), "utf8"), success.stdout);
  assert.equal(await readFile(path.join(directory, "failed.stderr"), "utf8"), success.stderr);
  await writeFile(path.join(directory, "collision.stdout"), "caller-owned", { flag: "wx" });
  await assert.rejects(
    runRetainedCommand(directory, "collision", process.execPath, args, options),
    { code: "EEXIST" },
  );
  assert.equal(await readFile(path.join(directory, "collision.stdout"), "utf8"), "caller-owned");
});

void test("accepts only a real host's exact completion bytes and retains invalid evidence", async (context) => {
  const directory = await mkdtemp(path.join(tmpdir(), "rigor-editor-completion-"));
  context.after(async () => {
    await rm(directory, { recursive: true, force: true });
  });
  const marker = path.join(directory, "completion");
  await assert.rejects(requireHostCompletion(marker, "host did not complete"), { code: "ENOENT" });
  for (const value of ["", "partial", "ok", "ok\nextra"]) {
    await writeFile(marker, value);
    await assert.rejects(
      requireHostCompletion(marker, "host did not complete"),
      /host did not complete/u,
    );
    assert.equal(await readFile(marker, "utf8"), value);
  }
  await writeFile(marker, "ok\n");
  await requireHostCompletion(marker, "host did not complete");
  assert.equal(await readFile(marker, "utf8"), "ok\n");
});

void test("collects real command files and ignores incomplete host fixtures without inventing observations", async (context) => {
  const allocation = await mkdtemp(path.join(tmpdir(), "rigor-editor-fixture-"));
  context.after(async () => {
    await rm(allocation, { recursive: true, force: true });
  });
  const fixtures = path.join(allocation, "fixtures");
  const output = path.join(allocation, "output");
  await mkdir(fixtures);
  await mkdir(output);
  await writeFile(path.join(fixtures, "not-a-fixture"), "ordinary file");
  await mkdir(path.join(fixtures, "unrelated-directory"));
  await mkdir(path.join(fixtures, "rigor-vscode-integration-incomplete"));
  const native = path.join(fixtures, "rigor-native-build-observation");
  await mkdir(native);
  const command = await runRetainedCommand(
    native,
    "compiler-command",
    process.execPath,
    ["--version"],
    { cwd: native, timeoutMilliseconds: HANG_GUARD_MILLISECONDS },
  );
  await writeFile(path.join(native, "unrelated"), "not transported");
  const other = path.join(fixtures, "rigor-workbench-real-command");
  await mkdir(other);
  await writeFile(path.join(other, "stdout"), command.stdout);
  assert.deepEqual(await collectHostEvidence(fixtures, output, "1.125.0", process.platform), []);
  assert.equal(
    await readFile(
      path.join(output, "fixtures", path.basename(native), "compiler-command.stdout"),
      "utf8",
    ),
    command.stdout,
  );
  await assert.rejects(
    readFile(path.join(output, "fixtures", path.basename(native), "unrelated")),
    { code: "ENOENT" },
  );
  assert.equal(
    await readFile(path.join(output, "fixtures", path.basename(other), "stdout"), "utf8"),
    command.stdout,
  );
  const badFixtures = path.join(allocation, "bad-fixtures");
  const bad = path.join(
    badFixtures,
    "rigor-vscode-integration-nonfile/workspace/.rigor/vscode-host.json",
  );
  await mkdir(bad, { recursive: true });
  await assert.rejects(collectHostEvidence(badFixtures, output, "1.125.0", process.platform), {
    code: "EISDIR",
  });
  assert.deepEqual(await readFile(path.join(fixtures, "not-a-fixture"), "utf8"), "ordinary file");
});
