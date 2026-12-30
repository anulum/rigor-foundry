// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — native Windows command supervisor under real operating-system faults

/**
 * Drive the public Windows command supervisor through faults that a real host can have: a
 * directory in PATH that Windows cannot look into, an image that changes while it runs, and an
 * input pipe that keeps a reader after the whole job has ended. Nothing is replaced here. The faults that no
 * host produces on request stand in `windowsProcessFaults.test.ts`.
 * @module
 */

import assert from "node:assert/strict";
import { copyFile, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { environmentWithoutCoverage } from "../support/childEnvironment.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";
import { holdHandles } from "../support/windowsHandleHolder.js";

/** Every case needs a real Windows host; a hang ends it. */
const onWindows = { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS };

/**
 * Create a disposable working directory removed after the test.
 * @param context - Owning test context.
 * @returns Absolute directory path.
 */
async function workspace(context: TestContext): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), "rigor-native-real-fault-"));
  context.after(async () => {
    await rm(root, { recursive: true, force: true });
  });
  return root;
}

/**
 * Read the line that a child writes, as soon as it is complete.
 * @param file - Path that the child creates.
 * @returns The line without its end.
 */
async function written(file: string): Promise<string> {
  for (;;) {
    const text = await readFile(file, "utf8").catch(() => "");
    if (text.endsWith("\n")) return text.trimEnd();
    await delay(20);
  }
}

void test(
  "a PATH directory that Windows cannot look into is refused and not passed over",
  onWindows,
  async (context) => {
    const { runWindowsCommand, WindowsCommandFailure } =
      await import("../../src/windowsProcess.js");
    const root = await workspace(context);
    // Windows takes at most 32,767 characters, so it cannot say whether the file is there.
    const tooLong = "C:\\" + "directory\\".repeat(4_000);
    const environment = {
      ...Object.fromEntries(
        Object.entries(process.env).filter(([key]) => key.toUpperCase() !== "PATH"),
      ),
      // The second directory holds the real executable: a lookup that goes on would find it.
      PATH: [tooLong, path.dirname(process.execPath)].join(";"),
    };
    await assert.rejects(
      runWindowsCommand("node", ["-e", ""], {
        cwd: root,
        environment,
        timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
        maximumOutputBytes: 8192,
      }),
      (error: unknown): boolean => {
        assert.ok(error instanceof Error && !(error instanceof WindowsCommandFailure));
        assert.equal((error as NodeJS.ErrnoException).code, "ENAMETOOLONG");
        return true;
      },
    );
  },
);

void test(
  "an image whose write time changes while it runs is refused after its exit",
  onWindows,
  async (context) => {
    const { runWindowsCommand, WindowsCommandFailure } =
      await import("../../src/windowsProcess.js");
    const root = await workspace(context);
    const image = path.join(root, "tool.exe");
    await copyFile(process.execPath, image);
    // The guard on the image stops a write and a second name, but no change of its times.
    await assert.rejects(
      runWindowsCommand(image, ["-e", "require('node:fs').utimesSync(process.execPath,1,1)"], {
        cwd: root,
        environment: environmentWithoutCoverage(),
        timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
        maximumOutputBytes: 8192,
      }),
      (error: unknown): boolean => {
        assert.ok(error instanceof WindowsCommandFailure);
        assert.equal(error.message, "native executable identity changed during execution");
        assert.equal(error.output.code, 0, error.output.stderr.toString("utf8"));
        assert.equal(error.settled, true);
        return true;
      },
    );
  },
);

void test(
  "input that a foreign process keeps pending retains its resources until the write ends",
  onWindows,
  async (context) => {
    const { runWindowsCommand, WindowsCommandFailure } =
      await import("../../src/windowsProcess.js");
    const root = await workspace(context);
    const image = path.join(root, "tool.exe");
    await copyFile(process.execPath, image);
    const identity = path.join(root, "child.pid");
    const go = path.join(root, "go");
    // The child never reads its input. It breaks the output limit once the holder is there.
    const child = [
      "const fs=require('node:fs');",
      "fs.writeFileSync(process.argv[1],process.pid+'\\n');",
      "setInterval(()=>{if(fs.existsSync(process.argv[2]))",
      "process.stdout.write('x'.repeat(64));},20);",
    ].join("\n");
    const refused = assert.rejects(
      runWindowsCommand(image, ["-e", child, identity, go], {
        cwd: root,
        environment: environmentWithoutCoverage(),
        timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
        maximumOutputBytes: 32,
        input: Buffer.alloc(1_048_577, 97),
      }),
      (error: unknown): boolean => {
        assert.ok(error instanceof WindowsCommandFailure);
        assert.equal(error.message, "RigorFoundry CLI output exceeded 32 bytes");
        assert.equal(error.settled, true);
        assert.ok(error.cause instanceof AggregateError);
        assert.deepEqual(
          error.cause.errors.map((reason: Error) => reason.message),
          [error.message, "native input write completion is unconfirmed; resources retained"],
        );
        return true;
      },
    );
    const pid = Number(await Promise.race([written(identity), refused]));
    const release = await holdHandles(pid);
    try {
      await writeFile(go, "");
      await refused;
      // The supervisor still guards the image and its folders, so nobody can move it.
      await assert.rejects(rename(image, image + ".moved"), /EBUSY|EPERM|EACCES/u);
    } finally {
      await release();
    }
    // The pipe has lost its last reader: the write ends and with it the guard on the image.
    await rm(image, { maxRetries: 200, retryDelay: 20 });
  },
);
