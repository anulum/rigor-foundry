// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — native process input, image and conversation refusals

/**
 * Drive the public native runner with real refused inputs, real images and real children.
 * Every refusal comes from the production checks themselves; nothing native is substituted.
 * @module
 */

import assert from "node:assert/strict";
import { copyFile, link, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

/**
 * Create a disposable working directory removed after the test.
 * @param context - Owning test context.
 * @param prefix - Directory name prefix.
 * @returns Absolute directory path.
 */
async function workspace(context: TestContext, prefix: string): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), prefix));
  context.after(async () => {
    await rm(root, { recursive: true, force: true });
  });
  return root;
}

/**
 * Build ordinary finite options for one command.
 * @param cwd - Existing absolute working directory.
 * @param environment - Complete child environment.
 * @returns Explicit bounded options.
 */
function options(
  cwd: string,
  environment: NodeJS.ProcessEnv = { ...process.env },
): {
  cwd: string;
  environment: NodeJS.ProcessEnv;
  timeoutMilliseconds: number;
  maximumOutputBytes: number;
} {
  return {
    cwd,
    environment,
    timeoutMilliseconds: HANG_GUARD_MILLISECONDS,
    maximumOutputBytes: 65_536,
  };
}

void test(
  "native result checks admit only their documented outcomes",
  { skip: process.platform !== "win32" },
  async () => {
    const { WindowsResourceError, checkExact, checkWait, checkedRange } =
      await import("../../src/windowsNativeChecks.js");
    assert.doesNotThrow(() => {
      checkExact("ResumeThread", 1, 1);
    });
    assert.throws(
      () => {
        checkExact("ResumeThread", 2, 1, "primary thread resume");
      },
      (error: unknown): boolean =>
        error instanceof WindowsResourceError &&
        error.api === "ResumeThread" &&
        error.message.includes("primary thread resume"),
    );
    assert.equal(checkWait("WaitForSingleObject", 0), 0);
    assert.equal(checkWait("WaitForSingleObject", 258), 258);
    assert.throws(() => checkWait("WaitForSingleObject", 0xffffffff), WindowsResourceError);
    assert.equal(checkedRange("ReadFile", 4, 1, 4), 4);
    for (const value of ["4", 1.5, Number.MAX_SAFE_INTEGER + 2, 0, 5]) {
      assert.throws(
        () => checkedRange("ReadFile", value, 1, 4, "available output read"),
        (error: unknown): boolean =>
          error instanceof WindowsResourceError && error.code === 13 && error.api === "ReadFile",
      );
    }
  },
);

void test(
  "executable selection refuses ambiguous, non-PE and absent images before any process exists",
  { skip: process.platform !== "win32" },
  async (context) => {
    const { runWindowsCommand } = await import("../../src/windowsProcess.js");
    const root = await workspace(context, "rigor-native-image-select-");
    await assert.rejects(
      runWindowsCommand("C:node.exe", [], options(root)),
      /drive-relative executable paths are ambiguous/u,
    );
    const script = path.join(root, "tool.cmd");
    await writeFile(script, "@exit /b 0\r\n", { flag: "wx" });
    await assert.rejects(
      runWindowsCommand(script, [], options(root)),
      /native Windows CLI requires a PE executable/u,
    );
    const withoutPath = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => key.toUpperCase() !== "PATH"),
    );
    await assert.rejects(
      runWindowsCommand("node", [], options(root, withoutPath)),
      /configured native Windows executable was not found/u,
    );
    await assert.rejects(
      runWindowsCommand("node", [], options(root, { ...withoutPath, PATH: "relative\\bin" })),
      /configured native Windows executable was not found/u,
    );
    await assert.rejects(runWindowsCommand(path.join(root, "absent.exe"), [], options(root)), {
      code: "ENOENT",
    });
  },
);

void test(
  "a PATH command name resolves to its real image with the implied extension",
  { skip: process.platform !== "win32" },
  async (context) => {
    const { runWindowsCommand } = await import("../../src/windowsProcess.js");
    const root = await workspace(context, "rigor-native-path-lookup-");
    const withoutPath = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => key.toUpperCase() !== "PATH"),
    );
    const result = await runWindowsCommand(
      path.win32.basename(process.execPath).replace(/\.exe$/iu, ""),
      ["-p", "'found'"],
      options(root, {
        ...withoutPath,
        Path: ["relative\\first", path.win32.dirname(process.execPath)].join(";"),
      }),
    );
    assert.equal(result.code, 0);
    assert.equal(result.stdout.toString("utf8"), "found\n");
  },
);

void test(
  "environment and budget refusals happen before the native image is opened",
  { skip: process.platform !== "win32" },
  async (context) => {
    const { runWindowsCommand } = await import("../../src/windowsProcess.js");
    const root = await workspace(context, "rigor-native-environment-");
    for (const environment of [
      { ...process.env, RIGOR_CASE: "a", rigor_case: "b" },
      { ...process.env, "RIGOR=NAME": "a" },
      { ...process.env, RIGOR_NUL: "a\0b" },
    ]) {
      await assert.rejects(
        runWindowsCommand(process.execPath, ["-p", "1"], options(root, environment)),
        /native Windows environment names and values must be unambiguous/u,
      );
    }
    await assert.rejects(
      runWindowsCommand(
        process.execPath,
        ["-p", "1"],
        options(root, { ...process.env, RIGOR_LARGE: "x".repeat(1_100_000) }),
      ),
      /native Windows environment exceeds its finite bound/u,
    );
    await assert.rejects(
      runWindowsCommand(process.execPath, ["-p", "1"], {
        ...options(root),
        timeoutMilliseconds: 0,
      }),
      /native Windows command arguments and budgets must be explicit and finite/u,
    );
  },
);

void test(
  "real image refusals: an over-long command line, a non-executable image and a linked image",
  { skip: process.platform !== "win32" },
  async (context) => {
    const { runWindowsCommand, WindowsCommandFailure } =
      await import("../../src/windowsProcess.js");
    const { WindowsResourceError } = await import("../../src/windowsNativeChecks.js");
    const root = await workspace(context, "rigor-native-image-refusal-");
    const systemRoot = process.env["SystemRoot"];
    assert.ok(systemRoot !== undefined && path.win32.isAbsolute(systemRoot));
    // This image is refused as well, when it is opened. The message shows which refusal comes
    // first, and so that nothing was opened for a command line that Windows cannot take.
    const single = path.join(root, "single.exe");
    await copyFile(path.join(systemRoot, "System32", "whoami.exe"), single);
    await link(single, path.join(root, "second-name.exe"));
    await assert.rejects(
      runWindowsCommand(single, ["x".repeat(33_000)], options(root)),
      (error: unknown): boolean => {
        assert.ok(error instanceof WindowsCommandFailure);
        assert.equal(error.message, "native command line exceeds the Windows character bound");
        assert.equal(error.settled, true);
        return true;
      },
    );
    const invalid = path.join(root, "invalid.exe");
    await writeFile(invalid, "not a portable executable\r\n", { flag: "wx" });
    await assert.rejects(
      runWindowsCommand(invalid, [], options(root)),
      (error: unknown): boolean => {
        assert.ok(error instanceof WindowsCommandFailure);
        assert.equal(error.settled, true);
        assert.ok(error.cause instanceof AggregateError);
        const original: unknown = error.cause.errors[0];
        assert.ok(original instanceof WindowsResourceError);
        assert.equal(original.api, "CreateProcessW");
        // The real loader refuses the image: ERROR_BAD_EXE_FORMAT (193), or on hosted
        // Windows Server ERROR_EXE_MACHINE_TYPE_MISMATCH (216).
        assert.ok([193, 216].includes(original.code), String(original.code));
        return true;
      },
    );
    await assert.rejects(
      runWindowsCommand(single, [], options(root)),
      (error: unknown): boolean =>
        error instanceof WindowsCommandFailure &&
        error.message === "native executable must be a single-link regular file",
    );
  },
);

void test(
  "a deadline that the search for the program used up starts nothing",
  { skip: process.platform !== "win32" },
  async (context) => {
    const { runWindowsCommand, WindowsCommandFailure } =
      await import("../../src/windowsProcess.js");
    const root = await workspace(context, "rigor-native-deadline-");
    // Each of these folders is asked for before the right one, which takes far more than the
    // one millisecond. Windows would refuse the working directory, which is not there, when it
    // starts the program. The message shows that it was not asked to.
    const folders = Array.from({ length: 2_000 }, (_, index) =>
      path.join(root, `absent-${String(index)}`),
    );
    const environment = { PATH: [...folders, path.dirname(process.execPath)].join(";") };
    await assert.rejects(
      runWindowsCommand(path.basename(process.execPath), ["-p", "1"], {
        ...options(path.join(root, "absent"), environment),
        timeoutMilliseconds: 1,
      }),
      (error: unknown): boolean =>
        error instanceof WindowsCommandFailure &&
        error.message === "RigorFoundry CLI timed out after 1 ms" &&
        error.settled,
    );
  },
);

void test(
  "worker conversations require an initial request and one bounded reply",
  { skip: process.platform !== "win32" },
  async (context) => {
    const { runWindowsCommand, WindowsCommandFailure } =
      await import("../../src/windowsProcess.js");
    const root = await workspace(context, "rigor-native-conversation-");
    // An image with two names is refused as well, when it is opened. The message shows which
    // refusal comes first, and so that nothing was started for a conversation without a request.
    const image = path.join(root, "child.exe");
    await copyFile(process.execPath, image);
    await link(image, path.join(root, "second-name.exe"));
    // One handler serves the refusal before any output and the empty reply after real output.
    const emptyReply = {
      onOutput: (_chunk: Buffer, reply: (bytes: Buffer) => void): void => {
        reply(Buffer.alloc(0));
      },
    };
    for (const request of [{}, { input: Buffer.alloc(0) }]) {
      await assert.rejects(
        runWindowsCommand(image, ["-p", "1"], {
          ...options(root),
          ...request,
          conversation: emptyReply,
        }),
        (error: unknown): boolean =>
          error instanceof WindowsCommandFailure &&
          error.message === "native worker conversation requires a finite initial request" &&
          error.settled,
      );
    }
    const ready = "process.stdout.write('ready');setInterval(()=>{},1000);";
    for (const respond of [
      (reply: (bytes: Buffer) => void): void => {
        emptyReply.onOutput(Buffer.alloc(0), reply);
      },
      (reply: (bytes: Buffer) => void): void => {
        reply(Buffer.from("first"));
        reply(Buffer.from("second"));
      },
    ]) {
      await assert.rejects(
        runWindowsCommand(process.execPath, ["-e", ready], {
          ...options(root),
          input: Buffer.from("request"),
          conversation: {
            onOutput: (_chunk, reply): void => {
              respond(reply);
            },
          },
        }),
        (error: unknown): boolean =>
          error instanceof WindowsCommandFailure &&
          error.message === "native worker reply is absent, repeated or exceeds its bound" &&
          error.settled,
      );
    }
  },
);
