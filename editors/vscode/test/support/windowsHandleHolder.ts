// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — a foreign process that keeps the handles of another one

/**
 * Keep the open handles of a process alive in a second process outside its job.
 *
 * A debugger or a scanner can do this on any Windows host. A pipe whose reader has ended then
 * still has a reader, so a write into it stays pending after the whole job was terminated.
 * @module
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import path from "node:path";
import { createInterface } from "node:readline";
import { environmentWithoutCoverage } from "./childEnvironment.js";

/** Windows PowerShell program: duplicate every handle, say how many, wait for the end of input. */
const program = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HandleHolder {
  [DllImport("kernel32", SetLastError = true)]
  static extern IntPtr OpenProcess(uint access, bool inherit, uint process);
  [DllImport("kernel32", SetLastError = true)]
  static extern bool DuplicateHandle(IntPtr source, IntPtr handle, IntPtr target,
    out IntPtr duplicate, uint access, bool inherit, uint options);
  [DllImport("kernel32")]
  static extern IntPtr GetCurrentProcess();
  public static int Hold(uint process) {
    IntPtr source = OpenProcess(0x40, false, process);
    if (source == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
    int held = 0;
    for (long value = 4; value <= 65536; value += 4) {
      IntPtr duplicate;
      if (DuplicateHandle(source, (IntPtr)value, GetCurrentProcess(), out duplicate, 0, false, 2))
        held += 1;
    }
    return held;
  }
}
'@
[Console]::Out.WriteLine([HandleHolder]::Hold([uint32]$env:RIGOR_HELD_PROCESS))
[Console]::Out.Flush()
[void][Console]::In.ReadToEnd()
`;

/**
 * Hold the handles that a process has open now.
 * @param pid - Process of the current user.
 * @returns A function that ends the holder and with it every held handle.
 */
export async function holdHandles(pid: number): Promise<() => Promise<void>> {
  const systemRoot = process.env["SystemRoot"];
  assert.ok(systemRoot !== undefined, "Windows names its own directory");
  const holder = spawn(
    path.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    [
      "-NoProfile",
      "-NonInteractive",
      "-EncodedCommand",
      Buffer.from(program, "utf16le").toString("base64"),
    ],
    {
      env: { ...environmentWithoutCoverage(), RIGOR_HELD_PROCESS: String(pid) },
      stdio: ["pipe", "pipe", "inherit"],
      windowsHide: true,
    },
  );
  const ended = once(holder, "close");
  // Without a line the holder has ended, and its own message stands in the test's output.
  const lines = createInterface({ input: holder.stdout })[Symbol.asyncIterator]();
  const { value: answer } = (await lines.next()) as { value?: string };
  assert.ok(Number(answer) > 0, `the holder has no handle: ${String(answer)}`);
  return async () => {
    holder.stdin.end();
    await ended;
  };
}
