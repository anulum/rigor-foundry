// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — native evidence worker guard handoff and owned cleanup

/**
 * Drive the real worker through its prepared-pair handoff and require exact cleanup refusals.
 * @module
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readdir, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { frame, identityRecord, parseFrame, type WorkerFrame } from "../../src/windowsProtocol.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

/** Exit status, every complete output frame and the diagnostics of one finished worker. */
interface Conversation {
  /** Process exit status. */
  code: number | null;
  /** Complete frames the worker wrote, in order. */
  frames: WorkerFrame[];
  /** Bytes after the last complete frame. */
  trailing: number;
  /** Complete standard error text. */
  stderr: string;
}

/**
 * Run the compiled worker, answer its first frame with each queued reply, and wait for it.
 * @param editor - Real editor package directory.
 * @param request - Complete first request frame.
 * @param replies - Bytes written once the first worker frame arrives; none closes stdin at once.
 * @returns Exit status, the worker's frames and its diagnostics.
 */
async function converse(
  editor: string,
  request: Buffer,
  replies: Buffer[] = [],
): Promise<Conversation> {
  const child = spawn(process.execPath, [path.join(editor, "out/src/windowsWorker.js")], {
    cwd: editor,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
    timeout: HANG_GUARD_MILLISECONDS,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
  });
  const completed = once(child, "close");
  const pending = [...replies];
  let output = Buffer.alloc(0);
  const diagnostic: Buffer[] = [];
  child.stderr.on("data", (chunk: Buffer): void => {
    diagnostic.push(chunk);
  });
  child.stdout.on("data", (chunk: Buffer): void => {
    output = Buffer.concat([output, chunk]);
    if (pending.length > 0 && parseFrame(output) !== undefined) child.stdin.end(pending.pop());
  });
  if (replies.length > 0) child.stdin.write(request);
  else child.stdin.end(request);
  await completed;
  const frames: WorkerFrame[] = [];
  let rest = output;
  for (let parsed = parseFrame(rest); parsed !== undefined; parsed = parseFrame(rest)) {
    frames.push(parsed.value);
    rest = rest.subarray(parsed.consumed);
  }
  return {
    code: child.exitCode,
    frames,
    trailing: rest.length,
    stderr: Buffer.concat(diagnostic).toString("utf8"),
  };
}

/**
 * List the operation kinds of the frames one worker wrote.
 * @param conversation - Finished worker.
 * @returns Frame kinds in output order.
 */
function kinds(conversation: Conversation): unknown[] {
  return conversation.frames.map((entry) => entry.header["kind"]);
}

/**
 * Allocate one private temporary parent and read its native identity.
 * @param prefix - Directory name prefix.
 * @returns Real path of the new directory and its lossless identity record.
 */
async function temporaryParent(
  prefix: string,
): Promise<{ allocation: string; parentIdentity: Record<string, unknown> }> {
  const { WindowsDirectory } = await import("../../src/windowsResources.js");
  const allocation = await realpath(await mkdtemp(path.join(tmpdir(), prefix)));
  const parent = WindowsDirectory.open(allocation);
  try {
    return { allocation, parentIdentity: identityRecord(parent.identity()) };
  } finally {
    parent.close();
  }
}

void test(
  "an unacknowledged handoff is refused and only the exact owned pair is cleaned",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async (context) => {
    const { WindowsDirectory } = await import("../../src/windowsResources.js");
    const editor = await realpath(path.resolve(__dirname, "../../.."));
    const { allocation, parentIdentity } = await temporaryParent("rigor-worker-handoff-");
    context.after(async () => {
      await rm(allocation, { recursive: true, force: true });
    });
    const foreign = WindowsDirectory.open(editor);
    let foreignIdentity: Record<string, unknown>;
    try {
      foreignIdentity = identityRecord(foreign.identity());
    } finally {
      foreign.close();
    }
    const validate = frame(
      {
        kind: "validate",
        reportBytes: 2,
        reviewBytes: 2,
        temporaryParent: allocation,
        parentIdentity,
        executable: process.execPath,
        cwd: editor,
        timeoutMilliseconds: 1000,
        electronRunAsNode: null,
      },
      Buffer.from("{}[]"),
    );

    const refusedKind = await converse(editor, validate, [frame({ kind: "nack" })]);
    const refusedPayload = await converse(editor, validate, [
      frame({ kind: "ack" }, Buffer.from("x")),
    ]);
    for (const outcome of [refusedKind, refusedPayload]) {
      assert.equal(outcome.code, 1, outcome.stderr);
      assert.deepEqual(kinds(outcome), ["prepared"]);
      assert.equal(outcome.trailing, 0);
      assert.match(outcome.stderr, /native validation guard handoff was not acknowledged/u);
    }
    const retained = (await readdir(allocation)).sort();
    assert.equal(retained.length, 2);
    for (const name of retained) assert.match(name, /^rigor-validation-[0-9a-f-]{36}$/u);

    const receipts = [...refusedKind.frames, ...refusedPayload.frames].map(
      (entry) => entry.header,
    );
    const owned: Record<string, unknown> = { ...receipts[0] };
    const base = { ...owned, kind: "cleanup", temporaryParent: allocation, parentIdentity };
    const files = owned["files"] as Record<string, unknown>[];
    const report: Record<string, unknown> = { ...files[0] };
    const reviews: Record<string, unknown> = { ...files[1] };
    const refusals: [Record<string, unknown>, RegExp][] = [
      [
        { ...base, parentIdentity: foreignIdentity },
        /native worker directory object differs from its owner receipt/u,
      ],
      [
        { ...base, name: "rigor-validation-not-a-uuid" },
        /owned private directory name is invalid/u,
      ],
      [
        { ...base, directory: foreignIdentity },
        /native worker directory object differs from its owner receipt/u,
      ],
      [{ ...base, files: [report] }, /owned validation pair receipt is incomplete/u],
      [{ ...base, files: "report.json" }, /owned validation pair receipt is incomplete/u],
      [{ ...base, files: [reviews, report] }, /owned validation file name differs/u],
      [
        { ...base, files: [{ ...report, sha256: "0".repeat(64) }, reviews] },
        /owned validation input changed before cleanup/u,
      ],
      [
        { ...base, files: [report, { ...reviews, identity: report["identity"] }] },
        /owned validation input changed before cleanup/u,
      ],
    ];
    for (const [header, diagnostic] of refusals) {
      const outcome = await converse(editor, frame(header));
      assert.equal(outcome.code, 1, outcome.stderr);
      assert.deepEqual(kinds(outcome), []);
      assert.match(outcome.stderr, diagnostic);
      assert.deepEqual((await readdir(allocation)).sort(), retained);
    }

    for (const receipt of receipts) {
      const cleaned = await converse(
        editor,
        frame({ ...receipt, kind: "cleanup", temporaryParent: allocation, parentIdentity }),
      );
      assert.equal(cleaned.code, 0, cleaned.stderr);
      assert.deepEqual(kinds(cleaned), ["cleaned"]);
    }
    assert.deepEqual(await readdir(allocation), []);
  },
);

void test(
  "an acknowledged handoff reports each real CLI outcome with its settlement receipt",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async (context) => {
    const editor = await realpath(path.resolve(__dirname, "../../.."));
    const { allocation, parentIdentity } = await temporaryParent("rigor-worker-outcome-");
    context.after(async () => {
      await rm(allocation, { recursive: true, force: true });
    });
    const base = {
      kind: "validate",
      reportBytes: 2,
      reviewBytes: 2,
      temporaryParent: allocation,
      parentIdentity,
      cwd: editor,
    };
    const scenarios: [Record<string, unknown>, (result: WorkerFrame) => void][] = [
      [
        {
          executable: process.execPath,
          timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
          electronRunAsNode: "1",
        },
        (result): void => {
          assert.equal(result.header["executionFailure"], null);
          assert.notEqual(result.header["code"], 0);
          assert.match(result.payload.toString("utf8"), /validate-review/u);
        },
      ],
      [
        {
          executable: path.join(allocation, "absent-cli.exe"),
          timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
          electronRunAsNode: null,
        },
        (result): void => {
          assert.deepEqual(
            { ...(result.header["executionFailure"] as Record<string, unknown>), diagnostic: "" },
            { settled: true, message: "RigorFoundry CLI could not be started", diagnostic: "" },
          );
          assert.equal(result.header["code"], 1);
          assert.equal(result.payload.length, 0);
        },
      ],
      [
        { executable: process.execPath, timeoutMilliseconds: 1, electronRunAsNode: "1" },
        (result): void => {
          const failure = result.header["executionFailure"] as Record<string, unknown>;
          assert.equal(failure["settled"], true);
          assert.notEqual(failure["message"], "RigorFoundry CLI could not be started");
          assert.equal(typeof failure["diagnostic"], "string");
        },
      ],
    ];
    for (const [fields, check] of scenarios) {
      const outcome = await converse(editor, frame({ ...base, ...fields }, Buffer.from("{}[]")), [
        frame({ kind: "ack" }),
      ]);
      assert.equal(outcome.code, 0, outcome.stderr);
      assert.deepEqual(kinds(outcome), ["prepared", "result"]);
      assert.equal(outcome.trailing, 0);
      outcome.frames.slice(1).forEach(check);
      const cleaned = await converse(
        editor,
        frame({
          ...outcome.frames.map((entry) => entry.header)[0],
          kind: "cleanup",
          temporaryParent: allocation,
          parentIdentity,
        }),
      );
      assert.equal(cleaned.code, 0, cleaned.stderr);
      assert.deepEqual(kinds(cleaned), ["cleaned"]);
    }
    assert.deepEqual(await readdir(allocation), []);
  },
);
