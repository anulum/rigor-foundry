// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — Windows evidence controller under injected worker and guard faults

/**
 * Drive the real Windows evidence controller through worker receipts and guard results that a
 * correct native worker never returns. The worker process runner and the native resource guards
 * are replaced by authored fakes (owner decision 2026-12-15: ABI fault injection is admitted so
 * the controller reaches 100 % coverage without exemptions); the frame protocol, the CLI failure
 * types and every controller line are the shipped code. A real test is impossible because a
 * correct native worker never returns these receipts; the nearest real behaviour runs on a
 * Windows host in `windowsWorkerRefusals.test.ts` (real malformed requests to the real worker)
 * and `windowsValidationBarrier.test.ts` (a genuine unseeded validation launch).
 * @module
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import path from "node:path";
import test, { mock } from "node:test";
import { pathToFileURL } from "node:url";
import { frame, identityRecord, parseFrame } from "../../src/windowsProtocol.js";
import type * as evidenceModule from "../../src/windowsEvidence.js";
import type { NativeFileIdentity } from "../../src/windowsResources.js";

/** Controller module under test, loaded after every fake is installed. */
type EvidenceModule = typeof evidenceModule;

/** Raw result the faked worker process returns. */
interface RunResult {
  /** Leader exit status. */
  code: number;
  /** Complete standard output. */
  stdout: Buffer;
  /** Complete standard error. */
  stderr: Buffer;
}

/** Options the controller passes to the worker runner. */
interface RunOptions {
  /** Complete initial request frame. */
  readonly input?: Buffer;
  /** Optional receipt conversation. */
  readonly conversation?: {
    readonly onOutput: (chunk: Buffer, reply: (bytes: Buffer) => void) => void;
  };
}

/** Faked runner failure, shaped as the shipped one. */
class FakeCommandFailure extends Error {
  /** Raw bounded streams. */
  public readonly output: RunResult;
  /** Whether the leader and its job settled. */
  public readonly settled: boolean;

  /**
   * Record one faked runner failure.
   * @param message - Public refusal.
   * @param output - Raw bounded streams.
   * @param settled - Settlement state.
   */
  public constructor(message: string, output: RunResult, settled: boolean) {
    super(message);
    this.output = output;
    this.settled = settled;
  }
}

/**
 * Return one native identity.
 * @param size - File size.
 * @param fileId - File identifier.
 * @returns Exact identity record.
 */
function identity(size: number, fileId: bigint): NativeFileIdentity {
  return {
    volume: 7,
    fileId,
    attributes: 32,
    links: 1,
    size: BigInt(size),
    written: 1n,
    created: 1n,
  };
}

const parentIdentity = identity(0, 1n);
const directoryIdentity = identity(0, 2n);
const name = "rigor-validation-0123456789abcdef0123456789abcdef0123";
const report = Buffer.from('{"report":true}');
const reviews = Buffer.from('{"reviews":true}');

/** Mutable behaviour of the fakes; reset before each case. */
interface Behaviour {
  /** Prepared receipt header the worker reports. */
  receipt: () => Record<string, unknown>;
  /** Chunks the worker writes before its result. */
  chunks: (receipt: Buffer) => Buffer[];
  /** Result frame after the prepared receipt. */
  result: () => Buffer;
  /** Runner behaviour for the validation request. */
  validate: (options: RunOptions) => Promise<RunResult>;
  /** Runner result of the cleanup request. */
  cleanup: () => RunResult;
  /** Runner result of an evidence read. */
  read: () => RunResult;
  /** Identity the controller's own file guard reads. */
  fileIdentity: (file: string) => NativeFileIdentity;
  /** Identity the controller's own directory guard reads. */
  directoryIdentity: () => NativeFileIdentity;
}

let behaviour: Behaviour;

/**
 * Replace one faked behaviour for the current case.
 * @param key - Behaviour to replace.
 * @param value - Replacement typed by the behaviour interface.
 */
function set<K extends keyof Behaviour>(key: K, value: Behaviour[K]): void {
  behaviour[key] = value;
}

/**
 * Return the hexadecimal digest the receipts carry.
 * @param bytes - Exact selected bytes.
 * @returns Lower-case SHA-256.
 */
function digest(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Restore one complete, correct validation. */
function reset(): void {
  const fresh: Behaviour = {
    receipt: () => ({
      kind: "prepared",
      parent: identityRecord(parentIdentity),
      name,
      directory: identityRecord(directoryIdentity),
      files: [
        {
          name: "report.json",
          sha256: digest(report),
          identity: identityRecord(identity(report.length, 3n)),
        },
        {
          name: "reviews.json",
          sha256: digest(reviews),
          identity: identityRecord(identity(reviews.length, 4n)),
        },
      ],
    }),
    chunks: (receipt) => [receipt],
    result: () =>
      frame(
        { kind: "result", executionFailure: null, stdoutBytes: 2, code: 0 },
        Buffer.from("ok"),
      ),
    validate: async (options) => {
      const receipt = frame(behaviour.receipt());
      const state = { replied: false };
      try {
        for (const chunk of behaviour.chunks(receipt))
          options.conversation?.onOutput(chunk, () => {
            state.replied = true;
          });
      } catch (error: unknown) {
        assert.ok(error instanceof Error, "the controller refuses a receipt with an Error");
        throw new FakeCommandFailure(
          error.message,
          { code: 1, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) },
          true,
        );
      }
      await Promise.resolve();
      return {
        code: 0,
        stdout: Buffer.concat([state.replied ? receipt : Buffer.alloc(0), behaviour.result()]),
        stderr: Buffer.alloc(0),
      };
    },
    cleanup: () => ({ code: 0, stdout: frame({ kind: "cleaned" }), stderr: Buffer.alloc(0) }),
    read: () => ({
      code: 0,
      stdout: frame({ kind: "read" }, Buffer.from("ab")),
      stderr: Buffer.alloc(0),
    }),
    fileIdentity: (file) =>
      file === "report.json" ? identity(report.length, 3n) : identity(reviews.length, 4n),
    directoryIdentity: () => directoryIdentity,
  };
  behaviour = fresh;
}
reset();

const source = path.join(__dirname, "../../src");
mock.module(pathToFileURL(path.join(source, "windowsProcess.js")).href, {
  cache: true,
  namedExports: {
    WindowsCommandFailure: FakeCommandFailure,
    runWindowsCommand: async (_executable: string, _args: string[], options: RunOptions) => {
      assert.ok(options.input, "every evidence request carries its frame");
      const parsed = parseFrame(options.input);
      assert.ok(parsed, "every evidence request is one complete frame");
      const request = parsed.value.header["kind"];
      if (request === "validate") return behaviour.validate(options);
      if (request === "cleanup") return behaviour.cleanup();
      return behaviour.read();
    },
  },
});
mock.module(pathToFileURL(path.join(source, "windowsResources.js")).href, {
  cache: true,
  namedExports: {
    bytesDigest: digest,
    sameIdentity: (left: NativeFileIdentity, right: NativeFileIdentity): boolean =>
      JSON.stringify(identityRecord(left)) === JSON.stringify(identityRecord(right)),
    WindowsDirectory: {
      open: () => ({
        identity: (): NativeFileIdentity => parentIdentity,
        close: (): void => undefined,
        child: (): Record<string, unknown> => ({
          identity: (): NativeFileIdentity => behaviour.directoryIdentity(),
          close: (): void => undefined,
          file: (file: string): Record<string, unknown> => ({
            identity: (): NativeFileIdentity => behaviour.fileIdentity(file),
            permissions: (): void => undefined,
            close: (): void => undefined,
          }),
        }),
      }),
    },
  },
});

let controller: EvidenceModule;

test.before(async () => {
  controller = await import("../../src/windowsEvidence.js");
});

test.beforeEach(reset);

/**
 * Validate the fixed pair once and return the refusal.
 * @returns The controller's refusal.
 */
async function validation(): Promise<unknown> {
  let refused: unknown;
  await assert.rejects(
    controller.validateWindowsPair("C:\\tools\\rigor.exe", "C:\\work", report, reviews, 1000),
    (error: unknown) => {
      refused = error;
      return true;
    },
  );
  return refused;
}

/**
 * Return the innermost message of a refusal chain.
 * @param error - Refusal returned by the controller.
 * @returns Messages of the refusal, its aggregated errors and causes.
 */
function messages(error: unknown): string[] {
  const found: string[] = [];
  const visit = (value: unknown): void => {
    if (!(value instanceof Error)) return;
    found.push(value.message);
    if (value instanceof AggregateError) for (const inner of value.errors) visit(inner);
    visit(value.cause);
  };
  visit(error);
  return found;
}

// S: owner decision 2026-12-15 (ABI fault injection); injects stderr diagnostics beside a successful read.
void test("worker diagnostics on a successful read are refused", async () => {
  set("read", () => ({ code: 0, stdout: frame({ kind: "read" }), stderr: Buffer.from("noise") }));
  await assert.rejects(controller.readWindowsEvidence("C:\\work", "a.txt", 4), {
    message: "native evidence worker returned unexpected diagnostics",
  });
});

// S: owner decision 2026-12-15 (ABI fault injection); injects trailing bytes after a read response.
void test("a read response with trailing bytes is refused", async () => {
  set("read", () => ({
    code: 0,
    stdout: Buffer.concat([frame({ kind: "read" }), Buffer.from("x")]),
    stderr: Buffer.alloc(0),
  }));
  await assert.rejects(controller.readWindowsEvidence("C:\\work", "a.txt", 4), {
    message: "native worker response is incomplete or has unexpected trailing bytes",
  });
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a read payload above the requested ceiling.
void test("a read payload above the requested ceiling is refused", async () => {
  await assert.rejects(controller.readWindowsEvidence("C:\\work", "a.txt", 1), {
    message: "native evidence worker exceeded the requested byte ceiling",
  });
});

void test(
  "an ambiguous Electron helper environment refuses before any ownership receipt",
  { skip: process.platform === "win32" },
  async () => {
    process.env["ELECTRON_RUN_AS_NODE"] = "1";
    process.env["electron_run_as_node"] = "1";
    try {
      const refusal = await validation();
      assert.ok(refusal instanceof AggregateError);
      assert.ok(messages(refusal).includes("Electron helper environment is ambiguous"));
      assert.ok(
        messages(refusal).some((message) =>
          message.startsWith("private input preparation failed"),
        ),
      );
    } finally {
      delete process.env["ELECTRON_RUN_AS_NODE"];
      delete process.env["electron_run_as_node"];
    }
  },
);

for (const [title, change, expected] of [
  [
    "an oversized receipt prefix",
    (): void => {
      set("chunks", () => [Buffer.alloc(32777)]);
    },
    "native prepared-input receipt exceeded its bound",
  ],
  [
    "a receipt of another kind",
    (): void => {
      const base = behaviour.receipt;
      set("receipt", () => ({ ...base(), kind: "result" }));
    },
    "native worker did not prepare an exact private pair",
  ],
  [
    "a receipt for another parent",
    (): void => {
      const base = behaviour.receipt;
      set("receipt", () => ({ ...base(), parent: identityRecord(identity(0, 9n)) }));
    },
    "native prepared parent differs from the controller guard",
  ],
  [
    "a receipt with an invalid directory name",
    (): void => {
      const base = behaviour.receipt;
      set("receipt", () => ({ ...base(), name: "rigor-validation-../x" }));
    },
    "native private directory receipt name is invalid",
  ],
  [
    "a receipt for another directory",
    (): void => {
      set("directoryIdentity", () => identity(0, 9n));
    },
    "native private directory differs from its worker guard",
  ],
  [
    "a receipt with one file",
    (): void => {
      const base = behaviour.receipt;
      set("receipt", () => ({ ...base(), files: [] }));
    },
    "native private pair receipt is incomplete",
  ],
  [
    "a receipt whose digest differs from the selected bytes",
    (): void => {
      const base = behaviour.receipt;
      set("receipt", () => {
        const receipt = base();
        const files = receipt["files"] as Record<string, unknown>[];
        return { ...receipt, files: [{ ...files[0], sha256: "0".repeat(64) }, files[1]] };
      });
    },
    "native private input receipt differs from the selected exact bytes",
  ],
  [
    "a controller guard that differs from the worker guard",
    (): void => {
      set("fileIdentity", () => identity(1, 99n));
    },
    "controller private input guard differs from the worker guard",
  ],
] as const) {
  void test(`${title} is refused and its partial objects are retained`, async () => {
    change();
    const refusal = await validation();
    assert.ok(refusal instanceof AggregateError, String(refusal));
    assert.ok(messages(refusal).includes(expected), messages(refusal).join(" | "));
  });
}

// S: owner decision 2026-12-15 (ABI fault injection); injects a receipt split across output chunks.
void test("a receipt split across chunks is assembled before it is judged", async () => {
  set("chunks", (receipt) => [receipt.subarray(0, 3), receipt.subarray(3)]);
  const result = await controller.validateWindowsPair(
    "C:\\tools\\rigor.exe",
    "C:\\work",
    report,
    reviews,
    1000,
  );
  assert.deepEqual(result, { stdout: "ok", stderr: "" });
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a worker result without a preparation receipt.
void test("a worker that never prepares the pair is refused", async () => {
  set("chunks", () => []);
  const refusal = await validation();
  assert.ok(messages(refusal).includes("native validation returned no complete prepared pair"));
});

// S: owner decision 2026-12-15 (ABI fault injection); injects an inner failure without a settlement receipt.
void test("an inner failure without a settlement receipt is refused after cleanup", async () => {
  set("result", () =>
    frame({ kind: "result", executionFailure: {}, stdoutBytes: 0, code: 1 }, Buffer.alloc(0)),
  );
  const refusal = await validation();
  assert.ok(refusal instanceof Error && !(refusal instanceof AggregateError));
  assert.equal(refusal.message, "native CLI settlement receipt is absent");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects an unconfirmed inner settlement.
void test("an unconfirmed inner settlement retains the input guards", async () => {
  set("result", () =>
    frame(
      { kind: "result", executionFailure: { settled: false }, stdoutBytes: 0, code: 1 },
      Buffer.alloc(0),
    ),
  );
  const refusal = await validation();
  assert.ok(refusal instanceof Error);
  assert.match(refusal.message, /settlement is unconfirmed; independent input guards retained/u);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects an unsettled worker runner.
void test("an unsettled worker runner retains the input guards", async () => {
  set("validate", () =>
    Promise.reject(
      new FakeCommandFailure(
        "leader unsettled",
        { code: 1, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) },
        false,
      ),
    ),
  );
  const refusal = await validation();
  assert.ok(refusal instanceof Error);
  assert.match(refusal.message, /settlement is unconfirmed/u);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects an unconfirmed cleanup.
void test("a cleanup that is not confirmed retains the owned resources", async () => {
  set("cleanup", () => ({ code: 0, stdout: frame({ kind: "other" }), stderr: Buffer.alloc(0) }));
  const refusal = await validation();
  assert.ok(refusal instanceof AggregateError);
  assert.equal(refusal.errors.length, 1);
  assert.match(refusal.message, /cleanup was not confirmed/u);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a stdout length beyond the returned payload.
void test("a stdout length beyond the returned payload is refused", async () => {
  set("result", () =>
    frame({ kind: "result", executionFailure: null, stdoutBytes: 9, code: 0 }, Buffer.from("ok")),
  );
  const refusal = await validation();
  assert.ok(refusal instanceof Error);
  assert.equal(refusal.message, "native CLI stream receipt length is invalid");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a settled inner CLI failure with encoded streams.
void test("a settled inner CLI failure is reported with its decoded streams", async () => {
  set("result", () =>
    frame(
      {
        kind: "result",
        executionFailure: { settled: true, message: "inner refusal", diagnostic: "inner detail" },
        stdoutBytes: 2,
        code: 1,
      },
      Buffer.from("okerr"),
    ),
  );
  const refusal = await validation();
  assert.ok(refusal instanceof Error);
  assert.equal(refusal.message, "inner refusal");
  assert.deepEqual((refusal as Error & { output?: unknown }).output, {
    stdout: "ok",
    stderr: "err",
  });
});
