// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — retained editor command and host evidence

/**
 * Retain real process output and collect original host observations from owned fixtures.
 * @module
 */
import assert from "node:assert/strict";
import { cp, mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { CommandExecutionFailure, runCli } from "#cli";

/**
 * Execute a real command, retaining original streams before propagating its failure.
 * @param {string} directory - Owned output directory.
 * @param {string} name - Declared command phase.
 * @param {string} executable - Actual executable without a shell wrapper.
 * @param {string[]} args - Literal arguments.
 * @param {import("../src/cli.js").CommandOptions} options - Native runner bounds and environment.
 * @returns {Promise<import("../src/cli.js").CommandResult>} Original successful process output.
 */
export async function runRetainedCommand(directory, name, executable, args, options) {
  await writeFile(
    path.join(directory, name + ".argv.json"),
    JSON.stringify({ executable, args, cwd: options.cwd }) + "\n",
    { flag: "wx" },
  );
  try {
    const result = await runCli(executable, args, options);
    await writeFile(path.join(directory, name + ".stdout"), result.stdout, { flag: "wx" });
    await writeFile(path.join(directory, name + ".stderr"), result.stderr, { flag: "wx" });
    return result;
  } catch (error) {
    if (error instanceof CommandExecutionFailure) {
      await writeFile(path.join(directory, name + ".stdout"), error.output.stdout, { flag: "wx" });
      await writeFile(path.join(directory, name + ".stderr"), error.output.stderr, { flag: "wx" });
    }
    throw error;
  }
}

/**
 * Require a real host's complete assertion marker before accepting its journey.
 * @param {string} filename - Original host completion file.
 * @param {string} diagnostic - Owning journey's refusal description.
 * @returns {Promise<void>} Completion only for the exact original marker.
 */
export async function requireHostCompletion(filename, diagnostic) {
  assert.equal(await readFile(filename, "utf8"), "ok\n", diagnostic);
}

/**
 * Collect original retained fixture evidence without inventing missing host observations.
 * @param {string} fixtures - Owned completed host fixture root.
 * @param {string} directory - Owned profile evidence directory.
 * @param {string} version - Actual supported host version.
 * @param {string} platform - Actual producer platform.
 * @returns {Promise<Record<string, unknown>[]>} Original admitted host observation records.
 */
export async function collectHostEvidence(fixtures, directory, version, platform) {
  /** @type {Record<string, unknown>[]} Actual host observation records. */
  const hosts = [];
  for (const entry of await readdir(fixtures, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    let kind;
    let relative;
    if (entry.name.startsWith("rigor-vscode-integration-")) {
      kind = "single";
      relative = "workspace/.rigor/vscode-host.json";
    } else if (entry.name.startsWith("rigor-workspace-host-")) {
      kind = "workspace";
      relative = "workspace-A/.rigor/workspace-host.json";
    } else if (
      entry.name.startsWith("rigor-native-binding-") ||
      entry.name.startsWith("rigor-native-build-")
    ) {
      const target = path.join(directory, "fixtures", entry.name);
      await mkdir(target, { recursive: true });
      for (const name of await readdir(path.join(fixtures, entry.name))) {
        if (
          name !== "source-origin.json" &&
          !name.endsWith(".stdout") &&
          !name.endsWith(".stderr")
        )
          continue;
        await cp(path.join(fixtures, entry.name, name), path.join(target, name), {
          errorOnExist: true,
          force: false,
        });
      }
      continue;
    } else if (
      entry.name.startsWith("rigor-workbench-") ||
      entry.name.startsWith("rigor-native-artifact-") ||
      entry.name.startsWith("rigor-editor-coverage-") ||
      entry.name.startsWith("rigor-editor-metadata-")
    ) {
      await cp(path.join(fixtures, entry.name), path.join(directory, "fixtures", entry.name), {
        recursive: true,
        errorOnExist: true,
        force: false,
      });
      continue;
    } else continue;
    let bytes;
    try {
      bytes = await readFile(path.join(fixtures, entry.name, relative));
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") continue;
      throw error;
    }
    const host = /** @type {unknown} */ (JSON.parse(bytes.toString("utf8")));
    assert.ok(
      typeof host === "object" &&
        host !== null &&
        "vscodeVersion" in host &&
        "platform" in host &&
        "architecture" in host &&
        "nodeVersion" in host,
    );
    assert.equal(host.vscodeVersion, version);
    assert.equal(host.platform, platform);
    assert.equal(host.architecture, "x64");
    assert.match(String(host.nodeVersion), /^v[0-9]+\.[0-9]+\.[0-9]+$/u);
    hosts.push({ kind, observation: host });
    await cp(path.join(fixtures, entry.name), path.join(directory, "fixtures", entry.name), {
      recursive: true,
      errorOnExist: true,
      force: false,
    });
  }
  return hosts;
}
