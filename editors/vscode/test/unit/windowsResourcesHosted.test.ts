// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — real Windows filesystem and release refusals

/**
 * Exercise supported native validation with disposable resources.
 * @module
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import type { WindowsResourceError as NativeResourceError } from "../../src/windowsResources.js";
import { hostedWindows, mountFat32Volume } from "../support/windowsFat32.js";
import { HANG_GUARD_MILLISECONDS } from "../support/hangGuard.js";

const execute = promisify(execFile);

void test(
  "a real fixed FAT32 volume is refused",
  { skip: !hostedWindows, timeout: HANG_GUARD_MILLISECONDS },
  async (context) => {
    const abi = await import("../../src/windowsAbi.js");
    const { WindowsDirectory } = await import("../../src/windowsResources.js");
    const root = await mountFat32Volume(context);
    assert.equal(abi.getDriveType(root), 3);
    assert.throws(() => WindowsDirectory.open(root), /native evidence requires NTFS/u);
  },
);

void test(
  "a native DACL access denial removes the exclusively created file",
  { skip: process.platform !== "win32" },
  async (context) => {
    const abi = await import("../../src/windowsAbi.js");
    const { checkedHandle } = await import("../../src/windowsNativeChecks.js");
    const { WindowsDirectory, WindowsFile, WindowsResourceError, rejectAcquiredFile } =
      await import("../../src/windowsResources.js");
    const root = await mkdtemp(path.join(tmpdir(), "rigor-rejected-exclusive-"));
    context.after(async () => {
      await rm(root, { recursive: true });
    });
    WindowsDirectory.open(root).close();
    const fixture = path.join(root, "exclusive.txt");
    // Retain ordinary read, write and DELETE access and omit WRITE_DAC.
    const readWriteAndDelete = 0xc0010000;
    const handle = checkedHandle(
      "CreateFileW",
      abi.createFile(fixture, readWriteAndDelete, 1, null, 1, 0x80, null),
    );
    const owned = new WindowsFile(handle);
    try {
      assert.ok((await stat(fixture)).isFile());
      let refusal: NativeResourceError | undefined;
      assert.throws(
        () => {
          owned.permissions("FR");
        },
        (error: unknown): boolean => {
          assert.ok(error instanceof WindowsResourceError);
          assert.equal(error.api, "SetKernelObjectSecurity");
          assert.equal(error.code, 5);
          refusal = error;
          return true;
        },
      );
      assert.ok(refusal);
      assert.throws(
        () => rejectAcquiredFile(owned, true, refusal),
        (error: unknown): boolean => error === refusal,
      );
      await assert.rejects(stat(fixture), { code: "ENOENT" });
    } finally {
      owned.close();
    }
  },
);

void test(
  "a permitted writer changes a disposable file between native observations",
  { skip: process.platform !== "win32", timeout: HANG_GUARD_MILLISECONDS },
  async (context) => {
    const abi = await import("../../src/windowsAbi.js");
    const { checkedHandle, checkWin32 } = await import("../../src/windowsNativeChecks.js");
    const { WindowsFile, requireReadEnd, requireStableRead } =
      await import("../../src/windowsResources.js");
    const root = await mkdtemp(path.join(tmpdir(), "rigor-owned-observation-"));
    context.after(async () => {
      await rm(root, { recursive: true });
    });
    const fixture = path.join(root, "mutable.txt");
    await writeFile(fixture, "before\n", { flag: "wx" });
    const handle = checkedHandle(
      "CreateFileW",
      abi.createFile(fixture, 0x80000000, 3, null, 3, 0x2200000, null),
    );
    const owned = new WindowsFile(handle);
    try {
      const before = owned.identity();
      assert.equal(owned.read(16).toString("utf8"), "before\n");
      const afterText = "after the ordinary writer\n";
      await execute(
        process.execPath,
        [
          "-e",
          'require("node:fs").writeFileSync(process.argv[1], process.argv[2], { flag: "r+" })',
          fixture,
          afterText,
        ],
        { cwd: root, timeout: HANG_GUARD_MILLISECONDS, maxBuffer: 65_536 },
      );
      const after = owned.identity();
      assert.equal(after.fileId, before.fileId);
      assert.notEqual(after.size, before.size);
      assert.equal(await readFile(fixture, "utf8"), afterText);
      const count = [0];
      checkWin32("ReadFile", abi.readFile(owned.handle, Buffer.alloc(1), 1, count, null));
      assert.equal(count[0], 1);
      assert.throws(() => {
        requireReadEnd(count[0]);
      }, /native evidence file changed during its read/u);
      assert.throws(() => {
        requireStableRead(before, after);
      }, /native evidence file changed during its read/u);
    } finally {
      owned.close();
    }
  },
);

void test(
  "failed directory inspection and close both survive a released owned reference",
  { skip: process.platform !== "win32" },
  async (context) => {
    const abi = await import("../../src/windowsAbi.js");
    const { checkedHandle, checkWin32 } = await import("../../src/windowsNativeChecks.js");
    const { WindowsDirectory, WindowsResourceError, discardAndCloseDirectory } =
      await import("../../src/windowsResources.js");
    const root = await mkdtemp(path.join(tmpdir(), "rigor-owned-close-failures-"));
    context.after(async () => {
      await rm(root, { recursive: true });
    });
    const directory = WindowsDirectory.open(root);
    try {
      const expected = directory.identity();
      const handle = checkedHandle(
        "CreateFileW",
        abi.createFile(root, 0x80, 1, null, 3, 0x2200000, null),
      );
      checkWin32("CloseHandle", abi.closeHandle(handle));
      assert.throws(
        () => {
          discardAndCloseDirectory(handle, expected);
        },
        (error: unknown): boolean => {
          assert.ok(error instanceof AggregateError);
          assert.equal(error.message, "native Windows directory discard and close failed");
          const inspection: unknown = error.errors[0];
          const close: unknown = error.errors[1];
          assert.ok(inspection instanceof WindowsResourceError);
          assert.ok(close instanceof WindowsResourceError);
          assert.equal(inspection.api, "GetFileInformationByHandle");
          assert.equal(close.api, "CloseHandle");
          assert.equal(inspection.code, 6);
          assert.equal(close.code, 6);
          assert.equal(error.errors.length, 2);
          return true;
        },
      );
      assert.deepEqual(directory.identity(), expected);
    } finally {
      directory.close();
    }
  },
);
