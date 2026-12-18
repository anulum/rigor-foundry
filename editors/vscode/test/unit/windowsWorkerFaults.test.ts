// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — native evidence worker under injected guard and runner faults

/**
 * Run the real worker entry point in process against authored native guards, an authored CLI
 * runner and an authored standard input, so guard release and runner failures that a correct
 * Windows host does not produce on request reach their refusals (owner decision 2026-12-15: ABI
 * fault injection is admitted so the worker reaches 100 % coverage without exemptions). A real
 * test is impossible because a correct Windows host does not fail guard release or the CLI runner
 * on request; the nearest real behaviour runs on a Windows host in `windowsWorker.test.ts` (real
 * stdout closure and native read recovery) and `windowsWorkerRefusals.test.ts` (real refusals of
 * the real worker process).
 * @module
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";
import test, { mock } from "node:test";
import { pathToFileURL } from "node:url";
import { frame, identityRecord, parseFrame } from "../../src/windowsProtocol.js";
import type { NativeFileIdentity } from "../../src/windowsResources.js";

/**
 * Return one native identity.
 * @param fileId - File identifier.
 * @param size - File size.
 * @returns Exact identity record.
 */
function identity(fileId: bigint, size = 0): NativeFileIdentity {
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

/**
 * Return the hexadecimal digest the receipts carry.
 * @param bytes - Exact bytes.
 * @returns Lower-case SHA-256.
 */
function digest(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

const report = Buffer.from('{"report":true}');
const reviews = Buffer.from('{"reviews":true}');
const name = "rigor-validation-0123456789abcdef0123456789abcdef0123";
const contents: Record<string, Buffer> = { "report.json": report, "reviews.json": reviews };

/** Mutable behaviour of the fakes; reset before each case. */
interface Behaviour {
  /** Bytes a read guard returns for one leaf. */
  read: (leaf: string) => Buffer;
  /** Close behaviour of one file guard. */
  closeFile: (leaf: string) => void;
  /** CLI runner behaviour. */
  run: () => Promise<unknown>;
  /** Failure thrown by standard input instead of bytes. */
  inputFailure: unknown;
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

let input = Buffer.alloc(0);
let offset = 0;

/**
 * Return the exact bytes of one pair file.
 * @param leaf - File leaf name.
 * @returns The file's bytes.
 */
function content(leaf: string): Buffer {
  const bytes = contents[leaf];
  assert.ok(bytes, `the pair has no file ${leaf}`);
  return bytes;
}

/** Restore one correct host. */
function reset(): void {
  const fresh: Behaviour = {
    read: (leaf) => content(leaf),
    closeFile: () => undefined,
    run: () => Promise.resolve({ code: 0, stdout: Buffer.from("ok"), stderr: Buffer.alloc(0) }),
    inputFailure: undefined,
  };
  behaviour = fresh;
}
reset();

/**
 * Return one fake file guard.
 * @param leaf - File leaf name.
 * @returns Guard with the native file operations the worker calls.
 */
function file(leaf: string): Record<string, unknown> {
  return {
    write: (): void => undefined,
    permissions: (): void => undefined,
    read: () => behaviour.read(leaf),
    identity: () => identity(leaf === "report.json" ? 3n : 4n, content(leaf).length),
    discard: (): void => undefined,
    close: (): void => {
      behaviour.closeFile(leaf);
    },
  };
}

/** Fake private directory guard. */
const directory: Record<string, unknown> = {
  nativePath: "C:\\temp\\" + name,
  identity: () => identity(2n),
  file,
  close: (): void => undefined,
};

/** Fake temporary parent guard. */
const parent: Record<string, unknown> = {
  identity: () => identity(1n),
  child: () => directory,
  discardChild: (): void => undefined,
  close: (): void => undefined,
};

/** Faked runner failure, shaped as the shipped one. */
class FakeCommandFailure extends Error {}

const source = path.join(__dirname, "../../src");
mock.module("node:fs", {
  cache: true,
  namedExports: {
    readSync: (_descriptor: number, buffer: Buffer, start: number, length: number): number => {
      if (behaviour.inputFailure !== undefined) throw behaviour.inputFailure as Error;
      const count = Math.min(length, input.length - offset);
      input.copy(buffer, start, offset, offset + count);
      offset += count;
      return count;
    },
  },
});
mock.module(pathToFileURL(path.join(source, "windowsResources.js")).href, {
  cache: true,
  namedExports: {
    WindowsDirectory: { open: () => parent },
    bytesDigest: digest,
    sameIdentity: (left: NativeFileIdentity, right: NativeFileIdentity): boolean =>
      JSON.stringify(identityRecord(left)) === JSON.stringify(identityRecord(right)),
  },
});
mock.module(pathToFileURL(path.join(source, "windowsProcess.js")).href, {
  cache: true,
  namedExports: {
    WindowsCommandFailure: FakeCommandFailure,
    runWindowsCommand: () => behaviour.run(),
  },
});

const load = createRequire(__filename);
const worker = path.join(source, "windowsWorker.js");

/** Observable outcome of one worker run. */
interface Outcome {
  /** Frames written to standard output. */
  frames: Record<string, unknown>[];
  /** Diagnostic written to standard error. */
  diagnostic: string;
  /** Process exit status the worker set. */
  exitCode: number | string | undefined;
}

/**
 * Execute the real worker entry point once against the given standard input.
 * @param frames - Complete request frames on standard input.
 * @returns Output frames, diagnostic and exit status.
 */
async function run(...frames: Buffer[]): Promise<Outcome> {
  input = Buffer.concat(frames);
  offset = 0;
  const written: Buffer[] = [];
  let diagnostic = "";
  const fromWorker = (): boolean => String(new Error().stack).includes("windowsWorker.js");
  const originalOut = process.stdout.write.bind(process.stdout);
  const originalErr = process.stderr.write.bind(process.stderr);
  // One replacement serves both streams: it keeps what the worker writes and passes every
  // other write, such as the test runner's own output, to the original stream.
  const capture =
    (
      original: (chunk: Buffer | string, callback?: () => void) => boolean,
      keep: (chunk: Buffer | string) => void,
    ) =>
    (chunk: Buffer | string, callback?: () => void): boolean => {
      if (!fromWorker()) return original(chunk, callback);
      keep(chunk);
      callback?.();
      return true;
    };
  const stdout = mock.method(
    process.stdout,
    "write",
    capture(originalOut, (chunk) => {
      written.push(Buffer.from(chunk));
    }),
  );
  const stderr = mock.method(
    process.stderr,
    "write",
    capture(originalErr, (chunk) => {
      diagnostic += String(chunk);
    }),
  );
  process.exitCode = undefined;
  try {
    // eslint-disable-next-line @typescript-eslint/no-dynamic-delete -- re-run the entry point
    delete load.cache[worker];
    load(worker);
    for (let tick = 0; tick < 50; tick += 1) await new Promise((resolve) => setImmediate(resolve));
  } finally {
    stdout.mock.restore();
    stderr.mock.restore();
  }
  const exitCode = process.exitCode;
  process.exitCode = undefined;
  const all = Buffer.concat(written);
  const decoded: Record<string, unknown>[] = [];
  for (let start = 0; start < all.length;) {
    const parsed = parseFrame(all.subarray(start));
    assert.ok(parsed, "the worker writes only complete frames");
    decoded.push(parsed.value.header);
    start += parsed.consumed;
  }
  return { frames: decoded, diagnostic, exitCode };
}

/**
 * Return one validation request for the fixed pair.
 * @returns Complete request frame.
 */
function validateRequest(): Buffer {
  return frame(
    {
      kind: "validate",
      temporaryParent: "C:\\temp",
      parentIdentity: identityRecord(identity(1n)),
      executable: "C:\\tools\\rigor.exe",
      cwd: "C:\\work",
      reportBytes: report.length,
      reviewBytes: reviews.length,
      timeoutMilliseconds: 1000,
      electronRunAsNode: null,
    },
    Buffer.concat([report, reviews]),
  );
}

/**
 * Return one cleanup request for the fixed pair.
 * @returns Complete request frame.
 */
function cleanupRequest(): Buffer {
  return frame({
    kind: "cleanup",
    temporaryParent: "C:\\temp",
    parentIdentity: identityRecord(identity(1n)),
    name,
    directory: identityRecord(identity(2n)),
    files: ["report.json", "reviews.json"].map((leaf, index) => ({
      name: leaf,
      identity: identityRecord(identity(index === 0 ? 3n : 4n, content(leaf).length)),
      sha256: digest(content(leaf)),
    })),
  });
}

test.beforeEach(reset);

// S: owner decision 2026-12-15 (ABI fault injection); injects a read guard that returns other bytes.
void test("a read guard that returns other bytes refuses the validation", async () => {
  set("read", () => Buffer.from("tampered"));
  const outcome = await run(validateRequest());
  assert.equal(outcome.exitCode, 1);
  assert.match(
    outcome.diagnostic,
    /private validation input differs after read-guard acquisition/u,
  );
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a non-Error runner failure.
void test("a non-Error runner failure is reported as a generic native CLI failure", async () => {
  // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- the injected fault is a non-Error
  set("run", () => Promise.reject("refused"));
  const outcome = await run(validateRequest(), frame({ kind: "ack" }));
  assert.equal(outcome.exitCode, undefined, outcome.diagnostic);
  const result = outcome.frames.at(-1);
  assert.ok(result);
  assert.equal(result["kind"], "result");
  assert.deepEqual(result["executionFailure"], {
    settled: true,
    message: "RigorFoundry CLI could not be started",
    diagnostic: "native CLI failure",
  });
});

// S: owner decision 2026-12-15 (ABI fault injection); injects two guard release failures.
void test("two guard release failures during cleanup are reported together", async () => {
  set("closeFile", (leaf) => {
    throw new Error(`release of ${leaf} failed`);
  });
  const outcome = await run(cleanupRequest());
  assert.equal(outcome.exitCode, 1);
  assert.match(outcome.diagnostic, /native worker cleanup or guard release failed/u);
  assert.match(outcome.diagnostic, /release of report\.json failed/u);
  assert.match(outcome.diagnostic, /release of reviews\.json failed/u);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a non-Error standard input failure.
void test("a non-Error failure of standard input is reported as a worker failure", async () => {
  set("inputFailure", "input refused");
  const outcome = await run(cleanupRequest());
  assert.equal(outcome.exitCode, 1);
  assert.equal(outcome.diagnostic, "native worker failed\n");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects an Error runner failure.
void test("an Error runner failure keeps its own message as the diagnostic", async () => {
  set("run", () => Promise.reject(new Error("spawn refused")));
  const outcome = await run(validateRequest(), frame({ kind: "ack" }));
  const result = outcome.frames.at(-1);
  assert.ok(result);
  assert.deepEqual(result["executionFailure"], {
    settled: true,
    message: "RigorFoundry CLI could not be started",
    diagnostic: "spawn refused",
  });
});

void test("a cleanup whose guards all release reports the pair cleaned", async () => {
  const outcome = await run(cleanupRequest());
  assert.equal(outcome.exitCode, undefined, outcome.diagnostic);
  assert.deepEqual(outcome.frames, [{ kind: "cleaned", payloadBytes: 0 }]);
});

void test("a validation whose guards read the exact pair runs the CLI and reports its result", async () => {
  const outcome = await run(validateRequest(), frame({ kind: "ack" }));
  assert.equal(outcome.exitCode, undefined, outcome.diagnostic);
  const result = outcome.frames.at(-1);
  assert.ok(result);
  assert.equal(result["kind"], "result");
  assert.equal(result["executionFailure"], null);
  assert.equal(result["code"], 0);
});
