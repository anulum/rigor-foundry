// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — maintained editor process configuration

/**
 * Resolve the same explicit overrides and local defaults for all real editor consumers.
 * @module
 */
import path from "node:path";

/**
 * @typedef {object} EditorRuntimeEnvironment - Actual configured editor launch inputs.
 * @property {string} sourceRoot - Repository used for complete production-source fixtures.
 * @property {string} cli - Canonical RigorFoundry executable or its local command default.
 * @property {string} code - Actual VS Code executable or its local command default.
 */

/**
 * Resolve launch configuration without altering the invoking process environment.
 * @param {string} editor - Actual extension source root.
 * @param {Record<string, string | undefined>} environment - Invoking process environment.
 * @returns {EditorRuntimeEnvironment} Maintained paths and command defaults.
 */
export function editorRuntimeEnvironment(editor, environment) {
  return {
    sourceRoot: environment["RIGOR_FOUNDRY_SOURCE_ROOT"] ?? path.resolve(editor, "../.."),
    cli: environment["RIGOR_FOUNDRY_CLI"] ?? "rigor",
    code: environment["VSCODE_EXECUTABLE"] ?? "code",
  };
}
