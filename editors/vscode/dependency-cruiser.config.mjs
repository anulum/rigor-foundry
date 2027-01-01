// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — layers of the editor's modules

/**
 * Hold every import of the extension, its tests and its scripts to the layers of the editor.
 * Only the two modules at the edge know the host, and the native Windows part loads on demand.
 * @module
 */

/** @satisfies {import("dependency-cruiser").IConfiguration} */
export default {
  forbidden: [
    {
      name: "no-circle",
      comment: "A module that reads itself through another one cannot be tested or read alone.",
      severity: "error",
      from: {},
      to: { circular: true },
    },
    {
      name: "resolvable",
      comment: "An import that leads nowhere fails in the host and not here.",
      severity: "error",
      from: {},
      to: { couldNotResolve: true },
    },
    {
      name: "contracts-at-the-bottom",
      comment: "Every module may read the contracts, so they read none.",
      severity: "error",
      from: { path: "^src/contracts[.]ts$" },
      to: { path: "^src/" },
    },
    {
      name: "host-at-the-edge",
      comment: "Everything but the commands and the tree works and is tested without the host.",
      severity: "error",
      from: { path: "^src/", pathNot: "^src/(?:extension|treeView)[.]ts$" },
      to: { path: "^(?:vscode$|node_modules/@types/vscode/)" },
    },
    {
      name: "windows-on-demand",
      comment:
        "The native library loads only on Windows, so others import this part when they run.",
      severity: "error",
      from: { path: "^src/", pathNot: "^src/windows" },
      to: { path: "^src/windows", dynamic: false },
    },
    {
      name: "shipped-alone",
      comment: "The package holds the modules of src and the packages that it needs at run time.",
      severity: "error",
      from: { path: "^src/" },
      to: {
        path: "^(?:test/|scripts/|node_modules/)",
        pathNot: "^node_modules/(?:@types/(?:node|vscode)|koffi)/",
      },
    },
    {
      name: "tools-without-tests",
      comment: "Only the two scripts that start the tests in the host know the tests.",
      severity: "error",
      from: { path: "^scripts/", pathNot: "^scripts/run-(?:workspace|integration)-tests[.]mjs$" },
      to: { path: "^test/" },
    },
  ],
  options: {
    doNotFollow: { path: "node_modules" },
    enhancedResolveOptions: {
      conditionNames: ["import", "require", "node", "default", "types"],
      exportsFields: ["exports"],
    },
    tsConfig: { fileName: "tsconfig.json" },
    tsPreCompilationDeps: true,
  },
};
