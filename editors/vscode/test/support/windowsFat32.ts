// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — disposable hosted Windows filesystem fixture

/**
 * Create and clean up one image-backed filesystem without selecting a host disk.
 * @module
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import type { TestContext } from "node:test";
import { promisify } from "node:util";
import { HANG_GUARD_MILLISECONDS } from "./hangGuard.js";

const execute = promisify(execFile);

/** Native image provisioning is admitted only on the hosted Windows runners. */
export const hostedWindows =
  process.platform === "win32" && process.env["RUNNER_ENVIRONMENT"] === "github-hosted";

/**
 * Mount a freshly created fixed FAT32 volume and register its exact teardown.
 * @param context - Node test context that owns the cleanup.
 * @returns Drive root on the disposable image.
 */
export async function mountFat32Volume(context: TestContext): Promise<string> {
  assert.ok(hostedWindows);
  const runnerTemp = process.env["RUNNER_TEMP"];
  const systemRoot = process.env["SystemRoot"];
  assert.ok(runnerTemp && path.win32.isAbsolute(runnerTemp));
  assert.ok(systemRoot && path.win32.isAbsolute(systemRoot));
  const directory = await mkdtemp(path.join(runnerTemp, "rigor-fat32-"));
  const imageName = "fixture.vhdx";
  const image = path.join(directory, imageName);
  const scriptFile = path.join(directory, "create.txt");
  const powershell = path.join(systemRoot, "System32/WindowsPowerShell/v1.0/powershell.exe");
  const options = {
    cwd: directory,
    env: { ...process.env, RIGOR_TEST_VHD_IMAGE: image },
    timeout: HANG_GUARD_MILLISECONDS,
    maxBuffer: 65_536,
  };
  context.after(async () => {
    const members = await readdir(directory, { withFileTypes: true });
    for (const member of members.filter(({ name }) => name === imageName)) {
      assert.ok(member.isFile() && !member.isSymbolicLink());
      await execute(
        powershell,
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          [
            "$ErrorActionPreference = 'Stop'",
            "$image = Get-DiskImage -ImagePath $env:RIGOR_TEST_VHD_IMAGE",
            "if ($image.ImagePath -ne $env:RIGOR_TEST_VHD_IMAGE) { throw 'Fixture image identity mismatch' }",
            "if ($image.Attached) { Dismount-DiskImage -ImagePath $env:RIGOR_TEST_VHD_IMAGE | Out-Null }",
            "if ((Get-DiskImage -ImagePath $env:RIGOR_TEST_VHD_IMAGE).Attached) { throw 'Fixture image is still attached' }",
          ].join("\n"),
        ],
        options,
      );
    }
    await rm(directory, { recursive: true });
  });
  assert.match(image, /^[A-Za-z]:\\[^"\r\n]+\.vhdx$/u);
  await writeFile(
    scriptFile,
    [
      `create vdisk file="${image}" maximum=128 type=expandable`,
      `select vdisk file="${image}"`,
      "attach vdisk",
      "",
    ].join("\r\n"),
    { flag: "wx" },
  );
  await execute(path.join(systemRoot, "System32/diskpart.exe"), ["/s", scriptFile], options);

  const mounted = await execute(
    powershell,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      [
        "$ErrorActionPreference = 'Stop'",
        "$image = Get-DiskImage -ImagePath $env:RIGOR_TEST_VHD_IMAGE",
        "if (-not $image.Attached -or $image.ImagePath -ne $env:RIGOR_TEST_VHD_IMAGE) { throw 'Fixture image identity mismatch' }",
        "$disks = @($image | Get-Disk)",
        "if ($disks.Count -ne 1) { throw 'Fixture image must have one disk' }",
        "$disk = $disks[0]",
        "if ($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW') { throw 'Fixture disk must be fresh and isolated' }",
        "$partition = $disk | Initialize-Disk -PartitionStyle MBR -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter",
        "$volume = $partition | Format-Volume -FileSystem FAT32 -NewFileSystemLabel RigorU2 -Confirm:$false",
        "if ($volume.FileSystem -ne 'FAT32') { throw 'Fixture filesystem is not FAT32' }",
        "Write-Output $volume.DriveLetter",
      ].join("\n"),
    ],
    options,
  );
  const letter = mounted.stdout.trim();
  assert.match(letter, /^[A-Z]$/u);
  return letter + ":\\";
}
