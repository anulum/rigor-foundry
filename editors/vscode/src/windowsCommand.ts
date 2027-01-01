// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — what a caller gives to start a native Windows program

/**
 * Turn a caller's program, arguments and environment into the forms that Windows takes.
 * Nothing here opens a native handle, so a refusal leaves nothing to release.
 * @module
 */

import { stat } from "node:fs/promises";
import path from "node:path";

/**
 * Quote one literal Windows CRT argument, including quotes and trailing backslashes.
 * @param argument - Exact non-NUL argument.
 * @returns One fully quoted command-line argument without shell processing.
 */
function quoteArgument(argument: string): string {
  let output = '"';
  let slashes = 0;
  for (const character of argument) {
    if (character === "\\") {
      slashes += 1;
      continue;
    }
    output += "\\".repeat(character === '"' ? slashes * 2 + 1 : slashes) + character;
    slashes = 0;
  }
  return output + "\\".repeat(slashes * 2) + '"';
}

/**
 * Encode a program and its arguments as the one command line that Windows takes.
 * @param words - The program's path and its exact non-NUL arguments.
 * @returns NUL-terminated UTF-16 command line within the bound of Windows.
 */
export function commandLine(words: readonly string[]): Buffer {
  const command = Buffer.from(words.map(quoteArgument).join(" ") + "\0", "utf16le");
  if (command.length > 65534)
    throw new Error("native command line exceeds the Windows character bound");
  return command;
}

/**
 * Select an actual native executable using the caller's explicit environment.
 * @param executable - Absolute/relative executable path or PATH command name.
 * @param cwd - Absolute working directory, from which a relative path is read.
 * @param environment - Exact caller environment.
 * @returns Explicit drive-absolute image path; resource guards still validate it.
 */
export async function executablePath(
  executable: string,
  cwd: string,
  environment: NodeJS.ProcessEnv,
): Promise<string> {
  if (/^[A-Za-z]:[^\\/]/.test(executable))
    throw new Error("drive-relative executable paths are ambiguous");
  const direct = path.win32.isAbsolute(executable) || /[\\/]/.test(executable);
  const candidates = direct
    ? [path.win32.resolve(cwd, executable)]
    : (Object.entries(environment)
        .find(([key]) => key.toUpperCase() === "PATH")?.[1]
        ?.split(";")
        .filter((root) => path.win32.isAbsolute(root))
        .map((root) => path.win32.join(root, executable)) ?? []);
  let missing: Error | undefined;
  for (const candidate of candidates) {
    const image = path.win32.extname(candidate) === "" ? candidate + ".exe" : candidate;
    if (path.win32.extname(image).toLowerCase() !== ".exe")
      throw new Error("native Windows CLI requires a PE executable");
    try {
      if ((await stat(image)).isFile()) return image;
    } catch (error: unknown) {
      if (
        !(error instanceof Error) ||
        !("code" in error) ||
        !["ENOENT", "ENOTDIR"].includes(String(error.code))
      )
        throw error;
      missing = error;
    }
  }
  if (missing !== undefined) throw missing;
  throw new Error("configured native Windows executable was not found");
}

/**
 * Validate and encode the caller's exact case-insensitive Windows environment.
 * @param environment - Explicit complete caller environment.
 * @returns NUL-terminated UTF-16 environment block.
 */
export function environmentBlock(environment: NodeJS.ProcessEnv): Buffer {
  const entries = Object.entries(environment).filter(
    (entry): entry is [string, string] => entry[1] !== undefined,
  );
  if (
    entries.some(([key, value]) => !key || key.includes("=") || (key + value).includes("\0")) ||
    new Set(entries.map(([key]) => key.toUpperCase())).size !== entries.length
  ) {
    throw new Error("native Windows environment names and values must be unambiguous");
  }
  // Names are unique ignoring case (checked above), so an ordinal upper-case order is total.
  entries.sort(
    ([left], [right]) =>
      Number(left.toUpperCase() > right.toUpperCase()) -
      Number(left.toUpperCase() < right.toUpperCase()),
  );
  const block = Buffer.from(
    entries.map(([key, value]) => `${key}=${value}`).join("\0") + "\0\0",
    "utf16le",
  );
  if (block.length > 2097152)
    throw new Error("native Windows environment exceeds its finite bound");
  return block;
}
