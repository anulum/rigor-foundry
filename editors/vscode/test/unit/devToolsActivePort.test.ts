// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — owned profile port publication

/**
 * Read real DevToolsActivePort files, and on Windows a file a real process holds locked.
 * The lock is a FileShare.None handle held by Windows PowerShell, so the refusal is the
 * operating system's own EBUSY, not a substitute.
 * @module
 */

import assert from "node:assert/strict";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import test, { type TestContext } from "node:test";
import { readWorkbenchPort } from "../support/devToolsActivePort.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

/**
 * Write one real port file in an owned temporary directory.
 * @param context - Test whose end removes the directory.
 * @param contents - Exact file contents.
 * @returns The written file.
 */
async function portFile(context: TestContext, contents: string): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), "rigor-devtools-port-"));
  context.after(async () => {
    await rm(directory, { recursive: true, force: true });
  });
  const file = path.join(directory, "DevToolsActivePort");
  await writeFile(file, contents);
  return file;
}

/**
 * Hold a file under an exclusive Windows sharing lock until standard input closes.
 * @param context - Test whose end stops the holder, so a failed assertion never leaves it.
 * @param file - File to lock.
 * @returns The PowerShell process, after it reports that it holds the lock.
 */
async function holdLocked(
  context: TestContext,
  file: string,
): Promise<ChildProcessWithoutNullStreams> {
  const systemRoot = process.env["SystemRoot"];
  assert.ok(systemRoot && path.win32.isAbsolute(systemRoot));
  const powershell = path.join(systemRoot, "System32/WindowsPowerShell/v1.0/powershell.exe");
  const holder = spawn(
    powershell,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      [
        "$ErrorActionPreference = 'Stop'",
        // A writer's handle, as the editor's own: Windows lets Node read past a
        // FileShare.None handle that was opened only for reading.
        "$handle = [System.IO.File]::Open($env:RIGOR_LOCKED_FILE, 'Open', 'ReadWrite', 'None')",
        "[Console]::Out.WriteLine('locked')",
        "[Console]::Out.Flush()",
        "[void][Console]::In.ReadLine()",
        "$handle.Dispose()",
      ].join("; "),
    ],
    { env: { ...process.env, RIGOR_LOCKED_FILE: file }, stdio: ["pipe", "pipe", "pipe"] },
  );
  context.after(() => {
    holder.kill();
  });
  const [first] = (await once(holder.stdout, "data", {
    signal: AbortSignal.timeout(HANG_GUARD_MILLISECONDS),
  })) as [Buffer];
  assert.equal(first.toString("utf8").trim(), "locked");
  return holder;
}

/**
 * Release the lock and wait for the holder to exit cleanly.
 * @param holder - Process returned by holdLocked.
 */
async function release(holder: ChildProcessWithoutNullStreams): Promise<void> {
  const exited = once(holder, "exit");
  holder.stdin.end("\n");
  assert.deepEqual(await exited, [0, null]);
}

void test("a published port file is read exactly", async (context) => {
  const file = await portFile(context, "43210\n/devtools/browser/owned\n");
  assert.equal(await readWorkbenchPort(file, AbortSignal.timeout(HANG_GUARD_MILLISECONDS)), 43210);
});

void test("a missing port file is final, not waited for", async () => {
  const missing = path.join(tmpdir(), "rigor-devtools-port-missing", "DevToolsActivePort");
  await assert.rejects(readWorkbenchPort(missing, AbortSignal.timeout(HANG_GUARD_MILLISECONDS)), {
    code: "ENOENT",
  });
});

void test(
  "a port file held under a real sharing lock is read once the lock is released",
  { skip: process.platform !== "win32" },
  async (context) => {
    const file = await portFile(context, "43211\n/devtools/browser/owned\n");
    const holder = await holdLocked(context, file);
    let port: Promise<number> | undefined;
    try {
      await assert.rejects(readFile(file, "utf8"), { code: "EBUSY" });
      port = readWorkbenchPort(file, AbortSignal.timeout(HANG_GUARD_MILLISECONDS));
      await delay(300);
    } finally {
      // Released before the test's own cleanup, which cannot remove a held file.
      await release(holder);
    }
    assert.equal(await port, 43211);
  },
);

void test(
  "a port file still locked at the deadline is refused with the abort",
  { skip: process.platform !== "win32" },
  async (context) => {
    const file = await portFile(context, "43212\n");
    const holder = await holdLocked(context, file);
    try {
      await assert.rejects(readWorkbenchPort(file, AbortSignal.timeout(500)), {
        name: "AbortError",
      });
    } finally {
      await release(holder);
    }
  },
);
