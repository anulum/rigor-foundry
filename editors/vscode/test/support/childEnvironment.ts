// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — environment of a child that a test ends

/**
 * Keep V8's coverage out of a child that exits on its own while the runner ends it.
 * Its coverage file can be cut in the middle, and the editor profile then refuses it.
 * @module
 */

/**
 * Copy this process's environment for a child that must write no coverage.
 * Node puts NODE_V8_COVERAGE back into a child whose environment does not name it, so
 * deleting the name has no effect; only a name with an undefined value stays away.
 * @returns Environment whose NODE_V8_COVERAGE is named and undefined.
 */
export function environmentWithoutCoverage(): NodeJS.ProcessEnv {
  return { ...process.env, NODE_V8_COVERAGE: undefined };
}
