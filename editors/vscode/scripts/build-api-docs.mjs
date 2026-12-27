// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — developer documentation of the extension

/**
 * Build the developer documentation of every file that `tsconfig.json` of the current folder includes.
 * `typedoc.json` beside it describes the result, and one warning is enough to refuse it.
 * The TypeDoc command would search for the files with a function that minimatch 11 made private, so
 * this program hands them to TypeDoc and the search does not run.
 * @module
 */

import path from "node:path";
import process from "node:process";
import { Application, TSConfigReader, TypeDocReader } from "typedoc";
import ts from "typescript";

const project = process.cwd();
const app = await Application.bootstrap({}, [new TypeDocReader(), new TSConfigReader()]);
const { logger, options } = app;

/**
 * Tell whether no step so far gave an error or a warning.
 * @returns {boolean} Whether the documentation may still be written.
 */
function faultless() {
  return !logger.hasErrors() && !logger.hasWarnings();
}

/**
 * Name a module as the TypeDoc command does: without its suffix, and an index by its folder.
 * @param {string} file - Absolute path of a source file of the project.
 * @returns {string} The path from the project folder that the documentation shows.
 */
function moduleName(file) {
  return path
    .relative(project, file)
    .replaceAll(path.sep, "/")
    .replace(/(?:\/index)?\.m?[jt]s$/u, "");
}

const program = ts.createProgram(options.getFileNames(), options.getCompilerOptions(logger));
for (const fault of ts.getPreEmitDiagnostics(program)) {
  logger.error(ts.formatDiagnostic(fault, ts.createCompilerHost(program.getCompilerOptions())));
}
if (faultless()) {
  const files = new Set(program.getRootFileNames());
  const documentation = app.converter.convert(
    program
      .getSourceFiles()
      .filter((file) => files.has(file.fileName))
      .map((sourceFile) => ({
        displayName: moduleName(sourceFile.fileName),
        program,
        sourceFile,
      })),
  );
  app.validate(documentation);
  if (faultless()) await app.generateOutputs(documentation);
}
process.exitCode = faultless() ? 0 : 1;
