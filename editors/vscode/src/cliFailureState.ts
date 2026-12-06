// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — first process failure and native child cleanup

/**
 * Preserve the first refusal before shutting down a real child process.
 * Keep repeated failure notifications from replacing its original cause or repeating cleanup.
 * @module
 */

import type { ChildProcess } from "node:child_process";
import type { EvidenceRefusal } from "./contracts.js";

/** The first failure of one command, recorded before any cleanup can report another. */
export class CommandFailureState {
  /** Original refusal, assigned before a native process call can re-enter the recorder. */
  #failure: EvidenceRefusal | undefined;

  /**
   * Return the original refusal, or undefined while the command has not failed.
   * @returns First recorded command refusal.
   */
  public get value(): EvidenceRefusal | undefined {
    return this.#failure;
  }

  /**
   * Record only the first refusal and stop the actual command's deadline and process.
   * @param error - Refusal to retain if no earlier failure was recorded.
   * @param child - Actual Node child process owned by this command invocation.
   * @param timer - Actual invocation deadline, cancelled before process cleanup.
   */
  public record(error: EvidenceRefusal, child: ChildProcess, timer: NodeJS.Timeout): void {
    if (this.#failure !== undefined) {
      return;
    }
    this.#failure = error;
    clearTimeout(timer);
    if (child.pid === undefined) {
      return;
    }
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      child.kill("SIGKILL");
    }
  }
}
