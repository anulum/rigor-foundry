// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — native Windows command supervisor under injected ABI faults

/**
 * Drive the real Windows command supervisor through native failures that no live Windows host
 * produces on request. The koffi ABI, the resource wrappers, `stat`, the timer and the clock are
 * replaced by authored fakes (owner decision 2026-12-15: ABI fault injection is admitted so the
 * supervisor reaches 100 % coverage without exemptions). Every other line of the supervisor is
 * the shipped code. A real test is impossible because a live Windows host does not fail
 * CreateProcess, job accounting or handle release on request; the nearest real behaviour runs
 * on a Windows host in `windowsProcess.test.ts` (real pipes, early closure, process reaping and
 * recovery) and `windowsResources.test.ts` (real NTFS handles and native API results).
 * @module
 */

import assert from "node:assert/strict";
import * as realFileSystem from "node:fs/promises";
import path from "node:path";
import test, { mock } from "node:test";
import { pathToFileURL } from "node:url";
import type * as checksModule from "../../src/windowsNativeChecks.js";
import type * as processModule from "../../src/windowsProcess.js";

/** Supervisor module under test, loaded after every fake is installed. */
type ProcessModule = typeof processModule;

/** Win32 error of a closed pipe. */
const brokenPipe = 109;
/** Win32 error of a too-small buffer probe. */
const insufficientBuffer = 122;
/** Wait result of a still-running object. */
const timeout = 258;
/** Native image path the retained executable reports. */
const image = "\\\\?\\C:\\tools\\tool.exe";

/** File identity record compared before and after execution. */
interface Identity {
  /** Volume serial. */
  volume: number;
  /** File identifier. */
  fileId: string;
  /** File attributes. */
  attributes: number;
  /** Hard-link count. */
  links: number;
  /** File size. */
  size: number;
  /** Last write time. */
  written: number;
  /** Creation time. */
  created: number;
}

/** Callback of one asynchronous native write. */
type WriteCallback = (error: unknown, success: number) => void;

/** Mutable behaviour of every faked native operation; reset before each case. */
interface Behaviour {
  /** Result of `stat` for the resolved executable. */
  stat: (file: string) => Promise<{ isFile: () => boolean }>;
  /** Close result of one native handle. */
  closeHandle: (handle: bigint) => number;
  /** Job assignment result. */
  assignJob: () => number;
  /** Native image path written by the image query. */
  processImage: () => string;
  /** Asynchronous write behaviour. */
  write: (bytes: Buffer, count: number[], callback: WriteCallback) => void;
  /** Wait result for the leader process. */
  waitForObject: () => number;
  /** Job termination result. */
  terminateJob: () => number;
  /** Leader termination result. */
  terminateProcess: () => number;
  /** Job accounting query result. */
  queryJobInformation: () => number;
  /** Active process count reported by job accounting. */
  activeProcesses: () => number;
  /** Bytes still queued on each reader, by creation order: 0 stdout, 1 stderr. */
  output: Buffer[][];
  /** Attribute-list release behaviour, reached only by final resource release. */
  deleteAttributes: () => void;
  /** Identity of the executable on each query. */
  imageIdentity: () => Identity;
  /** Amount the virtual clock advances on each reading. */
  tick: () => number;
}

/** Identity every unchanged executable reports. */
const stableIdentity: Identity = {
  volume: 1,
  fileId: "1",
  attributes: 32,
  links: 1,
  size: 1,
  written: 1,
  created: 1,
};

let behaviour: Behaviour;

/**
 * Replace one faked behaviour for the current case.
 * @param key - Behaviour to replace.
 * @param value - Replacement typed by the behaviour interface.
 */
function set<K extends keyof Behaviour>(key: K, value: Behaviour[K]): void {
  behaviour[key] = value;
}

let lastError = 0;
let nextHandle = 0x100n;
let clock = 0;
const readers: bigint[] = [];

/** Restore the behaviour of one successful, already-exited native command. */
function reset(): void {
  lastError = 0;
  readers.length = 0;
  clock = 0;
  const fresh: Behaviour = {
    stat: () => Promise.resolve({ isFile: () => true }),
    closeHandle: () => 1,
    assignJob: () => 1,
    processImage: () => image,
    write: (bytes, count, callback) => {
      setImmediate(() => {
        count[0] = bytes.length;
        callback(null, 1);
      });
    },
    waitForObject: () => 0,
    terminateJob: () => 1,
    terminateProcess: () => 1,
    queryJobInformation: () => 1,
    activeProcesses: () => 0,
    output: [[], []],
    deleteAttributes: () => undefined,
    imageIdentity: () => stableIdentity,
    tick: () => 0,
  };
  behaviour = fresh;
}
reset();

/**
 * Allocate one distinct fake native handle.
 * @returns Fresh handle value.
 */
function handle(): bigint {
  nextHandle += 1n;
  return nextHandle;
}

const abiFake: Record<string, unknown> = {
  koffi: {
    sizeof: (): number => 64,
    encode: (): void => undefined,
    address: (): bigint => 0n,
    decode: (): Record<string, unknown> => ({ activeProcesses: behaviour.activeProcesses() }),
  },
  nativeTypes: { securityAttributes: {}, jobAccounting: {} },
  extendedLimitsType: {},
  startupInfoExType: {},
  getLastError: (): number => lastError,
  nativePointer: (value: unknown): bigint | null => value as bigint | null,
  createPipe: (reader: unknown[], writer: unknown[]): number => {
    reader[0] = handle();
    writer[0] = handle();
    readers.push(reader[0] as bigint);
    return 1;
  },
  closeHandle: (value: bigint): number => behaviour.closeHandle(value),
  createJob: (): bigint => handle(),
  setJobInformation: (): number => 1,
  initializeAttributes: (
    buffer: Buffer | null,
    _count: number,
    _flags: number,
    size: number[],
  ) => {
    if (buffer !== null) return 1;
    size[0] = 64;
    lastError = insufficientBuffer;
    return 0;
  },
  deleteAttributes: (): void => {
    behaviour.deleteAttributes();
  },
  setHandleInformation: (): number => 1,
  updateAttributes: (): number => 1,
  createProcess: (...args: unknown[]): number => {
    const info = args[9] as { process: unknown; thread: unknown };
    info.process = handle();
    info.thread = handle();
    return 1;
  },
  assignJob: (): number => behaviour.assignJob(),
  queryProcessImage: (_process: bigint, _flags: number, buffer: Buffer, length: number[]) => {
    const text = behaviour.processImage();
    buffer.write(text, 0, "utf16le");
    length[0] = text.length;
    return 1;
  },
  resumeThread: (): number => 1,
  writeFile: {
    async: (
      _handle: bigint,
      bytes: Buffer,
      _length: number,
      count: number[],
      _overlapped: null,
      callback: WriteCallback,
    ): void => {
      behaviour.write(bytes, count, callback);
    },
  },
  waitForObject: (): number => behaviour.waitForObject(),
  getExitCode: (_process: bigint, code: number[]): number => {
    code[0] = 0;
    return 1;
  },
  terminateJob: (): number => behaviour.terminateJob(),
  terminateProcess: (): number => behaviour.terminateProcess(),
  peekPipe: (
    reader: bigint,
    _buffer: null,
    _size: number,
    _read: null,
    available: number[],
  ): number => {
    const queue = behaviour.output[readers.indexOf(reader) - 1];
    assert.ok(queue, "every read pipe has an output queue");
    const [next] = queue;
    if (next === undefined) {
      lastError = brokenPipe;
      return 0;
    }
    available[0] = next.length;
    return 1;
  },
  readFile: (reader: bigint, buffer: Buffer, _size: number, count: number[]): number => {
    const queue = behaviour.output[readers.indexOf(reader) - 1];
    assert.ok(queue, "every read pipe has an output queue");
    const chunk = queue.shift();
    assert.ok(chunk, "a pipe is read only after it reported available bytes");
    chunk.copy(buffer);
    count[0] = chunk.length;
    return 1;
  },
  queryJobInformation: (): number => behaviour.queryJobInformation(),
};

const source = path.join(__dirname, "../../src");
mock.module(pathToFileURL(path.join(source, "windowsAbi.js")).href, {
  cache: true,
  namedExports: abiFake,
});
mock.module("node:fs/promises", {
  cache: true,
  namedExports: {
    ...realFileSystem,
    stat: (file: string) => behaviour.stat(file),
  },
});
mock.module("node:timers/promises", {
  cache: true,
  namedExports: {
    setTimeout: (milliseconds: number): Promise<void> => {
      clock += Math.max(milliseconds, 1);
      return new Promise((resolve) => setImmediate(resolve));
    },
  },
});
mock.method(performance, "now", (): number => {
  clock += behaviour.tick();
  return clock;
});

/** Executable handle whose identity is queried before and after execution. */
const executable: Record<string, unknown> = {
  handle: 0x10n,
  identity: (): Identity => behaviour.imageIdentity(),
  close: (): void => undefined,
};

let supervisor: ProcessModule;

test.before(async () => {
  const checks = (await import("../../src/windowsNativeChecks.js")) as typeof checksModule;
  mock.module(pathToFileURL(path.join(source, "windowsResources.js")).href, {
    cache: true,
    namedExports: {
      WindowsResourceError: checks.WindowsResourceError,
      WindowsDirectory: {
        open: () => ({
          file: (): Record<string, unknown> => executable,
          close: (): void => undefined,
          identity: (): Identity => stableIdentity,
        }),
      },
      nativePath: (): string => image,
      requireHandle: (value: unknown): bigint => checks.checkedHandle("handle acquisition", value),
      requireInteger: (value: unknown): number => value as number,
      requireRecord: (value: unknown): Record<string, unknown> => value as Record<string, unknown>,
      sameIdentity: (left: Identity, right: Identity): boolean =>
        JSON.stringify(left) === JSON.stringify(right),
    },
  });
  supervisor = await import("../../src/windowsProcess.js");
});

/** Explicit public budgets of every faked command. */
const options = {
  cwd: "C:\\work",
  timeoutMilliseconds: 50,
  maximumOutputBytes: 1024,
  environment: { PATH: "C:\\tools" },
};

/**
 * Run the real supervisor once and return its refusal.
 * @param extra - Additional public options of this case.
 * @returns The supervisor's command failure.
 */
async function refusal(
  extra: Partial<Parameters<ProcessModule["runWindowsCommand"]>[2]> = {},
): Promise<InstanceType<ProcessModule["WindowsCommandFailure"]>> {
  let refused: unknown;
  await assert.rejects(
    supervisor.runWindowsCommand("C:\\tools\\tool.exe", [], { ...options, ...extra }),
    (error: unknown) => {
      refused = error;
      return true;
    },
  );
  assert.ok(refused instanceof supervisor.WindowsCommandFailure, String(refused));
  return refused;
}

test.beforeEach(reset);

void test("a non-missing executable lookup failure is rethrown unchanged", async () => {
  const denied = Object.assign(new Error("access denied"), { code: "EACCES" });
  set("stat", () => Promise.reject(denied));
  await assert.rejects(
    supervisor.runWindowsCommand("C:\\tools\\tool.exe", [], options),
    (error: unknown) => error === denied,
  );
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a non-Error native write failure.
void test("a non-Error native write failure becomes the input refusal after the loop", async () => {
  set("write", (_bytes, _count, callback) => {
    setImmediate(() => {
      callback("native write refused", 0);
    });
  });
  const failure = await refusal({ input: Buffer.from("request") });
  assert.equal(failure.message, "native Windows operation failed");
  assert.equal((failure.cause as AggregateError).errors.length, 1);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a second completion of one overlapped write.
void test("a second completion of one native write loses handle ownership", async () => {
  set("write", (bytes, count, callback) => {
    setImmediate(() => {
      count[0] = bytes.length;
      callback(null, 1);
      callback(null, 1);
    });
  });
  const failure = await refusal({ input: Buffer.from("request") });
  assert.equal(failure.message, "native handle ownership was lost");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a failed attribute-list release.
void test("a successful command whose final release fails reports a cleanup failure", async () => {
  set("deleteAttributes", () => {
    throw new Error("attribute list release failed");
  });
  const failure = await refusal();
  assert.equal(failure.message, "native Windows command cleanup failed");
  assert.equal(failure.output.code, 0);
  assert.ok((failure.cause as AggregateError).errors.length > 0);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a created process image that differs.
void test("a created process with a different image is refused", async () => {
  set("processImage", () => "\\\\?\\C:\\tools\\other.exe");
  const failure = await refusal();
  assert.equal(failure.message, "created native image differs from the retained executable");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a failed reply write.
void test("a failed reply write is retained as the input refusal", async () => {
  let writes = 0;
  set("write", (bytes, count, callback) => {
    writes += 1;
    const first = writes === 1;
    setImmediate(() => {
      count[0] = first ? bytes.length : 0;
      callback(null, first ? 1 : 0);
    });
  });
  set("output", [[Buffer.from("frame")], []]);
  set("waitForObject", () => (behaviour.output[0]?.length === 0 ? 0 : timeout));
  const failure = await refusal({
    input: Buffer.from("request"),
    conversation: {
      onOutput: (_chunk, reply) => {
        reply(Buffer.from("reply"));
      },
    },
  });
  assert.equal(failure.message, "native worker input was not written completely");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects an executable identity change during execution.
void test("an executable that changes during execution is refused", async () => {
  let queries = 0;
  set("imageIdentity", () => {
    queries += 1;
    return queries === 1 ? stableIdentity : { ...stableIdentity, written: 2 };
  });
  const failure = await refusal();
  assert.equal(failure.message, "native executable identity changed during execution");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a leader the job never received.
void test("an unassigned running leader is terminated directly", async () => {
  let terminated = false;
  set("assignJob", () => {
    lastError = 5;
    return 0;
  });
  set("terminateProcess", () => {
    terminated = true;
    return 1;
  });
  set("waitForObject", () => (terminated ? 0 : timeout));
  const failure = await refusal();
  assert.match(failure.message, /job assignment/u);
  assert.equal(terminated, true);
  assert.equal(failure.settled, true);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a refused job termination.
void test("a refused job termination falls back to leader termination", async () => {
  let jobTerminations = 0;
  let terminated = false;
  set("terminateJob", () => {
    jobTerminations += 1;
    if (jobTerminations === 1) return 1;
    lastError = 5;
    return 0;
  });
  set("terminateProcess", () => {
    terminated = true;
    return 1;
  });
  set(
    "imageIdentity",
    (() => {
      let queries = 0;
      return (): Identity => {
        queries += 1;
        return queries === 1 ? stableIdentity : { ...stableIdentity, size: 2 };
      };
    })(),
  );
  set(
    "waitForObject",
    (() => {
      let waits = 0;
      return (): number => {
        waits += 1;
        if (waits === 1) return 0;
        return terminated ? 0 : timeout;
      };
    })(),
  );
  const failure = await refusal();
  assert.equal(failure.message, "native executable identity changed during execution");
  assert.equal(terminated, true);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a leader that never settles.
void test("a leader that never settles is reported unconfirmed", async () => {
  set("assignJob", () => 0);
  set("waitForObject", () => timeout);
  const failure = await refusal();
  assert.equal(failure.settled, false);
  const reasons = (failure.cause as AggregateError).errors.map((error: Error) => error.message);
  assert.ok(reasons.includes("native leader termination is unconfirmed"));
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a failed job accounting query.
void test("a failed job accounting query is reported", async () => {
  set("queryJobInformation", () => 0);
  const failure = await refusal();
  assert.equal(failure.message, "native Windows command cleanup failed");
  assert.equal(failure.settled, false);
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a job that never empties.
void test("a job that never empties is reported unconfirmed when the limit passes mid-loop", async () => {
  set("activeProcesses", () => 1);
  set("tick", () => 1500);
  const failure = await refusal();
  const reasons = (failure.cause as AggregateError).errors.map((error: Error) => error.message);
  assert.ok(reasons.includes("owned native job settlement is unconfirmed"));
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a native wait that throws during cleanup.
void test("a native wait that throws during cleanup is retained", async () => {
  let waits = 0;
  set("assignJob", () => 0);
  set("waitForObject", () => {
    waits += 1;
    if (waits > 1) throw new Error("native wait threw");
    return 0;
  });
  const failure = await refusal();
  const reasons = (failure.cause as AggregateError).errors.map((error: Error) => error.message);
  assert.ok(reasons.includes("native wait threw"));
  assert.equal(failure.settled, false);
});

void test("an input write that never completes retains its resources until it does", async () => {
  const pending: WriteCallback[] = [];
  const counts: number[][] = [];
  let length = 0;
  set("write", (bytes, count, callback) => {
    length = bytes.length;
    counts.push(count);
    pending.push(callback);
  });
  const failure = await refusal({ input: Buffer.from("request") });
  assert.match(failure.message, /timed out/u);
  const reasons = (failure.cause as AggregateError).errors.map((error: Error) => error.message);
  assert.ok(reasons.includes("native input write completion is unconfirmed; resources retained"));
  const closed: bigint[] = [];
  set("closeHandle", (value) => {
    closed.push(value);
    return 1;
  });
  const [count] = counts;
  const [complete] = pending;
  assert.ok(count && complete, "the pending write left its count and callback");
  count[0] = length;
  complete(null, 1);
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(closed.length > 0, "retained resources are released after the write completes");
});

// S: owner decision 2026-12-15 (ABI fault injection); injects a non-Error executable lookup failure.
void test("a non-Error executable lookup failure is rethrown unchanged", async () => {
  const failure = { reason: "not an Error" };
  // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- the injected fault is a non-Error
  set("stat", () => Promise.reject(failure));
  await assert.rejects(
    supervisor.runWindowsCommand("C:\\tools\\tool.exe", [], options),
    (error: unknown) => error === failure,
  );
});

void test("a job that empties after one polling interval settles", async () => {
  let queries = 0;
  set("activeProcesses", () => {
    queries += 1;
    return queries === 1 ? 1 : 0;
  });
  const result = await supervisor.runWindowsCommand("C:\\tools\\tool.exe", [], options);
  assert.equal(result.code, 0);
  assert.equal(queries, 2);
});

void test("a missing first PATH candidate falls through to the next one", async () => {
  const looked: string[] = [];
  set("stat", (file) => {
    looked.push(file);
    return looked.length === 1
      ? Promise.reject(Object.assign(new Error("missing"), { code: "ENOENT" }))
      : Promise.resolve({ isFile: () => true });
  });
  const result = await supervisor.runWindowsCommand("tool", [], {
    ...options,
    environment: { PATH: "C:\\missing;C:\\tools" },
  });
  assert.equal(result.code, 0);
  assert.deepEqual(looked, ["C:\\missing\\tool.exe", "C:\\tools\\tool.exe"]);
});

void test("a command whose input write completes in full succeeds", async () => {
  const result = await supervisor.runWindowsCommand("C:\\tools\\tool.exe", [], {
    ...options,
    input: Buffer.from("request"),
  });
  assert.equal(result.code, 0);
});
