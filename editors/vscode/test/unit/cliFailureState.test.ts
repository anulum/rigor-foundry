// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — first failure retention with real process handles

/**
 * Keep the first actual process refusal when later failures arrive.
 * Exercise the native child fallback and deadline cancellation without replacing process APIs.
 * @module
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { CommandExecutionFailure, runCli } from "../../src/cli.js";
import { CommandFailureState } from "../../src/cliFailureState.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

/**
 * Register and await the real process failure and cleanup contract.
 * @returns Completion after both native refusals and the reaped child are checked.
 */
async function run(): Promise<void> {
  await test("retains the first real refusal and clears the actual child deadline", async (context) => {
    const root = await mkdtemp(path.join(tmpdir(), "rigor-cli-first-failure-"));
    context.after(async () => {
      await rm(root, { recursive: true, force: true });
    });
    const errors: CommandExecutionFailure[] = [];
    for (const command of [
      { executable: path.join(root, "missing-executable"), args: [] },
      {
        executable: process.execPath,
        args: ["-e", "process.stderr.write('later process failure');process.exit(7)"],
      },
    ]) {
      await assert.rejects(
        runCli(command.executable, command.args, {
          cwd: root,
          timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
        }),
        (error: unknown): boolean => {
          assert.ok(error instanceof CommandExecutionFailure);
          errors.push(error);
          return true;
        },
      );
    }
    const [first, second] = errors;
    assert.ok(first instanceof CommandExecutionFailure);
    assert.ok(second instanceof CommandExecutionFailure);
    assert.equal(first.message, "RigorFoundry CLI could not be started");
    assert.match(second.message, /exit code 7/u);

    const child = spawn(process.execPath, ["-e", "setInterval(()=>{},1000)"], {
      cwd: root,
      shell: false,
      stdio: "ignore",
    });
    const closed = once(child, "close", { signal: AbortSignal.timeout(HANG_GUARD_MILLISECONDS) });
    context.after(() => {
      child.kill("SIGKILL");
    });
    await once(child, "spawn");
    const pid = child.pid;
    assert.ok(pid !== undefined);
    const timer = setTimeout(
      assert.equal,
      100,
      "deadline fired",
      "deadline cancelled",
      "The failed command deadline was not cleared",
    );
    context.after(() => {
      clearTimeout(timer);
    });
    const state = new CommandFailureState();
    assert.equal(state.value, undefined);
    state.record(first, child, timer);
    assert.equal(state.value, first);
    state.record(second, child, timer);
    assert.equal(state.value, first);
    assert.notEqual(state.value, second);
    await closed;
    assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
    await delay(150);
  });
}

void run();
