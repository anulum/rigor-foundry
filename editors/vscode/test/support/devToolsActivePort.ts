// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — owned profile port publication

/**
 * Read the port the owned application publishes in its profile's DevToolsActivePort file.
 * On Windows the application can still hold the file under a sharing lock right after it
 * appears, and a read is then refused with EBUSY; only that refusal is waited out.
 * @module
 */

import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { workbenchPort } from "./workbenchProtocol.js";

/**
 * Read the published port, waiting while the file is busy and until the signal aborts.
 * @param file - DevToolsActivePort path inside the owned profile.
 * @param signal - Deadline of the discovery; the wait rejects with an AbortError at it.
 * @returns Exact finite loopback port.
 */
export async function readWorkbenchPort(file: string, signal: AbortSignal): Promise<number> {
  for (;;) {
    try {
      return workbenchPort(await readFile(file, "utf8"));
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "EBUSY")) throw error;
    }
    await delay(50, undefined, { signal });
  }
}
