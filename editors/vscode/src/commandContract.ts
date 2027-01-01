// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — bounds and results of a command

/**
 * State what a shell-free command is given, what it returns and how it is refused.
 * Every way to run a command reads this module and none reads another way.
 * @module
 */

import { EvidenceRefusal } from "./contracts.js";

/** Captured bounded output from one closed CLI invocation. */
export interface CommandResult {
  /** Exact UTF-8 decoding of the closed process's bounded standard output. */
  readonly stdout: string;
  /** Exact UTF-8 decoding of the closed process's bounded diagnostic output. */
  readonly stderr: string;
}

/** Process refusal paired with the bounded output captured before the child streams closed. */
export class CommandExecutionFailure extends EvidenceRefusal {
  /** Captured output prefix, limited by the invocation's combined byte ceiling. */
  public readonly output: CommandResult;

  /**
   * Preserve a safe explanation, bounded output, and the original diagnostic cause.
   * @param message - Authored explanation suitable for the command notification boundary.
   * @param output - Actual captured child streams, without exceeding the configured ceiling.
   * @param options - Original diagnostic cause retained for programmatic inspection.
   */
  public constructor(message: string, output: CommandResult, options?: ErrorOptions) {
    super(message, options);
    this.name = "CommandExecutionFailure";
    this.output = output;
  }
}

/** Explicit bounds and working directory for a shell-free CLI invocation. */
export interface CommandOptions {
  /** Existing working directory passed directly to the child process. */
  readonly cwd: string;
  /** Positive, safely representable Node timer delay in milliseconds. */
  readonly timeoutMilliseconds: number;
  /** Combined stdout/stderr byte ceiling; defaults to one mebibyte. */
  readonly maximumOutputBytes?: number;
  /** Complete child environment; omission inherits the calling process's environment. */
  readonly environment?: NodeJS.ProcessEnv;
}

/**
 * Refuse a command whose name or bounds no process can be started with.
 * @param executable - Program name or path, without shell expansion.
 * @param options - Execution deadline and combined byte ceiling.
 * @returns The combined byte ceiling, one mebibyte without a stated one.
 * @throws {EvidenceRefusal} For an empty name, a NUL character or a bound out of range.
 */
export function outputCeiling(executable: string, options: CommandOptions): number {
  if (executable.length === 0 || executable.includes("\0")) {
    throw new EvidenceRefusal("RigorFoundry executable must be a non-empty string");
  }
  const maximumOutputBytes = options.maximumOutputBytes ?? 1_048_576;
  if (
    !Number.isSafeInteger(maximumOutputBytes) ||
    maximumOutputBytes < 1 ||
    maximumOutputBytes > 67_108_864
  ) {
    throw new EvidenceRefusal(
      "maximum CLI output bytes must be an integer from 1 through 67108864",
    );
  }
  if (
    !Number.isSafeInteger(options.timeoutMilliseconds) ||
    options.timeoutMilliseconds < 1 ||
    options.timeoutMilliseconds > 2_147_483_647
  ) {
    throw new EvidenceRefusal(
      "CLI timeout must be an integer from 1 through 2147483647 milliseconds",
    );
  }
  return maximumOutputBytes;
}
