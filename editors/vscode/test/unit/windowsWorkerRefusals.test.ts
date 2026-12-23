// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — native evidence worker request refusals

/**
 * Send real malformed requests to the real worker process and require each exact refusal.
 * @module
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { buffer } from "node:stream/consumers";
import test from "node:test";
import { frame, identityRecord } from "../../src/windowsProtocol.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

/** Exit status and complete streams of one finished worker process. */
interface WorkerOutcome {
  /** Process exit status. */
  code: number | null;
  /** Complete standard output bytes. */
  stdout: Buffer;
  /** Complete standard error text. */
  stderr: string;
}

/**
 * Run the compiled worker once with one exact stdin byte sequence.
 * @param editor - Real editor package directory.
 * @param input - Complete bytes written to the worker before stdin closes.
 * @returns Exit status and both complete streams.
 */
async function runWorker(editor: string, input: Buffer): Promise<WorkerOutcome> {
  const child = spawn(process.execPath, [path.join(editor, "out/src/windowsWorker.js")], {
    cwd: editor,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
    timeout: HANG_GUARD_MILLISECONDS,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
  });
  const completed = once(child, "close");
  const output = buffer(child.stdout);
  const diagnostic = buffer(child.stderr);
  child.stdin.end(input);
  await completed;
  return {
    code: child.exitCode,
    stdout: await output,
    stderr: (await diagnostic).toString("utf8"),
  };
}

/**
 * Require one refused request: status one, no result frame and the exact diagnostic.
 * @param outcome - Finished worker process.
 * @param diagnostic - Refusal text the worker must report.
 */
function refused(outcome: WorkerOutcome, diagnostic: RegExp): void {
  assert.equal(outcome.code, 1, outcome.stderr);
  assert.equal(outcome.stdout.length, 0);
  assert.match(outcome.stderr, diagnostic);
  assert.ok(Buffer.byteLength(outcome.stderr, "utf8") <= 8192);
}

void test(
  "the worker refuses truncated, undersized and oversized request framing",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async () => {
    const editor = await realpath(path.resolve(__dirname, "../../.."));
    refused(
      await runWorker(editor, Buffer.alloc(0)),
      /native worker input ended before its complete frame/u,
    );
    refused(
      await runWorker(editor, Buffer.from([2, 0])),
      /native worker input ended before its complete frame/u,
    );
    const undersized = Buffer.alloc(4);
    undersized.writeUInt32LE(1);
    refused(await runWorker(editor, undersized), /native worker header is invalid/u);
    const oversized = Buffer.alloc(4);
    oversized.writeUInt32LE(16385);
    refused(await runWorker(editor, oversized), /native worker header is invalid/u);
    const complete = frame({ kind: "read", root: editor, path: editor, maximumBytes: 1 });
    refused(
      await runWorker(editor, complete.subarray(0, complete.length - 1)),
      /native worker input ended before its complete frame/u,
    );
  },
);

void test(
  "the worker refuses unsupported operations and payloads on payload-free requests",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async () => {
    const editor = await realpath(path.resolve(__dirname, "../../.."));
    const source = path.join(editor, "package.json");
    refused(
      await runWorker(editor, frame({ kind: "delete", root: editor, path: source })),
      /native worker operation is unsupported/u,
    );
    refused(
      await runWorker(
        editor,
        frame({ kind: "read", root: editor, path: source, maximumBytes: 16 }, Buffer.from("x")),
      ),
      /native read request must not carry payload/u,
    );
    refused(
      await runWorker(editor, frame({ kind: "cleanup" }, Buffer.from("x"))),
      /native cleanup request must not carry payload/u,
    );
  },
);

void test(
  "the worker reads only files strictly inside the requested workspace",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async () => {
    const editor = await realpath(path.resolve(__dirname, "../../.."));
    const outside = path.join(path.dirname(editor), "LICENSE");
    for (const candidate of [
      editor,
      outside,
      path.join(editor, "..", "vscode", "package.json", "..", "..", "..", "LICENSE"),
    ])
      refused(
        await runWorker(
          editor,
          frame({ kind: "read", root: editor, path: candidate, maximumBytes: 16 }),
        ),
        /native evidence path escapes its workspace/u,
      );
  },
);

void test(
  "validation refuses a pair whose length or parent identity differs from its header",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async (context) => {
    const { WindowsDirectory } = await import("../../src/windowsResources.js");
    const editor = await realpath(path.resolve(__dirname, "../../.."));
    const allocation = await realpath(await mkdtemp(path.join(tmpdir(), "rigor-worker-refusal-")));
    context.after(async () => {
      await rm(allocation, { recursive: true, force: true });
    });
    const parent = WindowsDirectory.open(allocation);
    const other = WindowsDirectory.open(editor);
    let parentIdentity: Record<string, unknown>;
    let otherIdentity: Record<string, unknown>;
    try {
      parentIdentity = identityRecord(parent.identity());
      otherIdentity = identityRecord(other.identity());
    } finally {
      other.close();
      parent.close();
    }
    const header = {
      kind: "validate",
      reportBytes: 2,
      reviewBytes: 2,
      temporaryParent: allocation,
      parentIdentity,
      executable: process.execPath,
      cwd: editor,
      timeoutMilliseconds: 1000,
      electronRunAsNode: null,
    };
    refused(
      await runWorker(editor, frame(header, Buffer.from("{}{"))),
      /native validation pair length differs from its header/u,
    );
    const foreign = await runWorker(
      editor,
      frame({ ...header, parentIdentity: otherIdentity }, Buffer.from("{}{}")),
    );
    refused(foreign, /native worker directory object differs from its owner receipt/u);
    assert.match(foreign.stderr, /native worker operation or guard release failed/u);
  },
);
