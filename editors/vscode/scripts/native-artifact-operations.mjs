// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — checked native artifact filesystem operations

/**
 * Preserve native destination guards and delegate process failure to Node's throwing API.
 * @module
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { constants } from "node:fs";
import { copyFile, lstat, mkdir } from "node:fs/promises";
import path from "node:path";
import { readMember } from "./native-artifact-inputs.mjs";

/**
 * Check every existing destination ancestor before any installation write.
 * @param {string} editor - Actual extension destination root.
 * @param {string} name - Admitted relative artifact member.
 * @returns {Promise<void>} Completion after original real-directory guards pass.
 */
export async function checkArtifactParents(editor, name) {
  let current = editor;
  for (const part of name.split("/").slice(0, -1)) {
    current = path.join(current, part);
    try {
      assert.ok(
        (await lstat(current)).isDirectory(),
        "native destination parent is not a real directory",
      );
    } catch (parentError) {
      if (!(
        parentError instanceof Error &&
        "code" in parentError &&
        parentError.code === "ENOENT"
      ))
        throw parentError;
    }
  }
}

/**
 * Install one admitted member exclusively, retaining an identical existing destination.
 * @param {string} payload - Original admitted payload root.
 * @param {string} editor - Actual extension destination root.
 * @param {string} name - Admitted relative artifact member.
 * @returns {Promise<void>} Completion after copy or exact existing-byte equality.
 */
export async function installArtifactMember(payload, editor, name) {
  const destination = path.join(editor, name);
  await mkdir(path.dirname(destination), { recursive: true });
  try {
    await copyFile(path.join(payload, name), destination, constants.COPYFILE_EXCL);
  } catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "EEXIST")) throw error;
    assert.ok(
      (await readMember(editor, name)).equals(await readMember(payload, name)),
      "existing native artifact destination differs",
    );
  }
}

/**
 * Run the actual native compiler entry point; Node throws on start or exit failure.
 * @param {string} editor - Actual source root containing the build script.
 * @returns {void} Completion only after the real compiler process succeeds.
 */
export function runNativeCompiler(editor) {
  execFileSync(process.execPath, [path.join(editor, "scripts/build-windows-native.mjs")], {
    cwd: editor,
    stdio: "inherit",
    shell: false,
  });
}
