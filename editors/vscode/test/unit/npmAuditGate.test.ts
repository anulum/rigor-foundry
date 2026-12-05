// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — npm advisory audit gate with expiring development waivers

/**
 * Judge recorded npm 11 audit reports against real lock tables and the waiver register.
 * Run the complete gate through a real child process that records the exact npm arguments.
 * @module
 */

import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  auditGate,
  auditedLock,
  judgeAudit,
  maxWaiverDays,
  npmCli,
  parseWaivers,
  resolveDependency,
  utcDay,
  waiverPath,
} from "../../scripts/npm-audit-gate.mjs";

const reason = "The newest documentation tool release needs this copy.";

/**
 * Build one register waiver with selected fields replaced.
 * @param changes - Replaced or removed fields.
 * @returns A waiver entry as the register stores it.
 */
function waiver(changes: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    advisory: "GHSA-g3hv-75wg-m249",
    ecosystem: "npm",
    expires: "2026-12-11",
    granted: "2026-12-04",
    lock: auditedLock,
    node: "node_modules/minimatch",
    package: "minimatch",
    reason,
    required_by: "node_modules/typedoc",
    version: "10.2.6",
    ...changes,
  };
}

/**
 * Serialise a register document.
 * @param waivers - Register entries.
 * @returns Register text.
 */
function register(waivers: unknown[]): string {
  return JSON.stringify({ schema_version: "1.1", waivers });
}

/**
 * Build the recorded npm 11.21.3 report for the two minimatch advisories reached through typedoc.
 * @param advisories - Advisory identifiers reported on the minimatch copy.
 * @returns A version 2 `npm audit --json` report.
 */
function report(advisories = ["GHSA-g3hv-75wg-m249", "GHSA-c859-jr93-m5j4"]): unknown {
  return {
    auditReportVersion: 2,
    vulnerabilities: {
      minimatch: {
        name: "minimatch",
        severity: "moderate",
        isDirect: false,
        via: advisories.map((id) => ({
          source: 1,
          name: "minimatch",
          dependency: "minimatch",
          url: "https://github.com/advisories/" + id,
          severity: "moderate",
          range: ">=7.0.0 <11.0.1",
        })),
        effects: ["typedoc"],
        range: "7.0.0 - 11.0.7",
        nodes: ["node_modules/minimatch"],
        fixAvailable: { name: "typedoc", version: "0.23.25", isSemVerMajor: true },
      },
      typedoc: {
        name: "typedoc",
        severity: "moderate",
        isDirect: true,
        via: ["minimatch"],
        effects: [],
        range: "0.23.26 - 0.28.20",
        nodes: ["node_modules/typedoc"],
        fixAvailable: { name: "typedoc", version: "0.23.25", isSemVerMajor: true },
      },
    },
    metadata: { vulnerabilities: { moderate: 2, total: 2 } },
  };
}

/**
 * Build a lock table in which typedoc alone resolves the top-level minimatch copy.
 * @param changes - Replaced lock entries; `undefined` removes one.
 * @returns A lockfile version 3 document.
 */
function lock(changes: Record<string, unknown> = {}): { packages: Record<string, unknown> } {
  const packages: Record<string, unknown> = {
    "": {
      dependencies: { koffi: "3.3.5" },
      devDependencies: { typedoc: "^0.28.20", eslint: "^9" },
    },
    "node_modules/koffi": { version: "3.3.5" },
    "node_modules/typedoc": {
      version: "0.28.20",
      dev: true,
      dependencies: { minimatch: "^10.2.5" },
    },
    "node_modules/minimatch": { version: "10.2.6", dev: true },
    "node_modules/eslint": { version: "9.0.0", dev: true, dependencies: { minimatch: "^10.2.5" } },
    "node_modules/eslint/node_modules/minimatch": { version: "11.0.10", dev: true },
    "node_modules/@scope/tool": {
      version: "1.0.0",
      dev: true,
      optionalDependencies: { glob: "1" },
    },
    "node_modules/@scope/tool/node_modules/glob": { version: "1.0.0", dev: true },
    "node_modules/broken": null,
  };
  for (const [key, value] of Object.entries(changes)) {
    if (value === undefined) Reflect.deleteProperty(packages, key);
    else packages[key] = value;
  }
  return { packages };
}

/**
 * Parse the default register as active on 5 December 2026.
 * @param waivers - Register entries.
 * @returns Active waivers.
 */
function active(
  waivers: unknown[] = [waiver(), waiver({ advisory: "GHSA-c859-jr93-m5j4" })],
): ReturnType<typeof parseWaivers>["waivers"] {
  const parsed = parseWaivers(register(waivers), "2026-12-05");
  assert.deepEqual(parsed.errors, []);
  return parsed.waivers;
}

void test("locates the npm program bundled beside official Node.js layouts", () => {
  assert.equal(
    npmCli("C:\\hostedtoolcache\\node\\26.14.0\\x64\\node.exe", "win32"),
    "C:\\hostedtoolcache\\node\\26.14.0\\x64\\node_modules\\npm\\bin\\npm-cli.js",
  );
  assert.equal(
    npmCli("/opt/node-v26.14.0-linux-x64/bin/node", "linux"),
    "/opt/node-v26.14.0-linux-x64/lib/node_modules/npm/bin/npm-cli.js",
  );
  assert.equal(utcDay(new Date("2026-12-04T23:59:59.999Z")), "2026-12-04");
  assert.equal(maxWaiverDays, 7);
  assert.equal(waiverPath, ".github/dependency-waivers.json");
});

void test("accepts complete waivers only before their expiry day", () => {
  const nested = waiver({
    advisory: "GHSA-c859-jr93-m5j4",
    node: "node_modules/typedoc/node_modules/minimatch",
    granted: "2026-12-04",
    expires: "2026-12-05",
  });
  const parsed = parseWaivers(register([waiver(), nested]), "2026-12-04");
  assert.deepEqual(parsed.errors, []);
  assert.deepEqual(parsed.waivers, [
    {
      advisory: "GHSA-g3hv-75wg-m249",
      packageName: "minimatch",
      node: "node_modules/minimatch",
      version: "10.2.6",
      requiredBy: "node_modules/typedoc",
      expires: "2026-12-11",
    },
    {
      advisory: "GHSA-c859-jr93-m5j4",
      packageName: "minimatch",
      node: "node_modules/typedoc/node_modules/minimatch",
      version: "10.2.6",
      requiredBy: "node_modules/typedoc",
      expires: "2026-12-05",
    },
  ]);
  assert.deepEqual(parseWaivers(register([waiver()]), "2026-12-11"), {
    waivers: [],
    errors: ["waiver 0: GHSA-g3hv-75wg-m249 on node_modules/minimatch expired on 2026-12-11"],
  });
});

void test("refuses malformed registers and every waiver outside its narrow scope", () => {
  const document = "dependency-waiver register must be {schema_version: '1.1', waivers: [...]}";
  for (const source of [
    "",
    "[]",
    "null",
    JSON.stringify({ schema_version: "1.1", waivers: [], extra: 1 }),
    JSON.stringify({ schema_version: "1.0", waivers: [] }),
    JSON.stringify({ schema_version: "1.1", waivers: {} }),
  ]) {
    const expected = source === "" ? "dependency-waiver register is not JSON" : document;
    assert.deepEqual(parseWaivers(source, "2026-12-05"), { waivers: [], errors: [expected] });
  }
  const cases: [unknown, string][] = [
    [null, "needs exactly the fields"],
    [{ ...waiver(), extra: 1 }, "needs exactly the fields"],
    [waiver({ ecosystem: "pypi" }), "covers only the npm lock editors/vscode/package-lock.json"],
    [waiver({ lock: "requirements/ci.txt" }), "covers only the npm lock"],
    [waiver({ advisory: "PYSEC-2026-2132" }), "names no GitHub advisory identifier"],
    [waiver({ advisory: 7 }), "names no GitHub advisory identifier"],
    [waiver({ package: "" }), "names no package, version or reason"],
    [waiver({ version: "" }), "names no package, version or reason"],
    [waiver({ reason: " " }), "names no package, version or reason"],
    [waiver({ node: "node_modules/glob" }), "names no lock path of its package"],
    [waiver({ required_by: "typedoc" }), "names no requiring lock path"],
    [waiver({ granted: "2026-12-04", expires: "2026-12-04" }), "must last 1 to 7 days"],
    [waiver({ granted: "2026-12-03", expires: "2026-12-11" }), "must last 1 to 7 days"],
    [waiver({ granted: "20261204" }), "must last 1 to 7 days"],
    [waiver({ expires: "2026-02-30" }), "must last 1 to 7 days"],
    [waiver({ expires: "2026-13-01" }), "must last 1 to 7 days"],
  ];
  for (const [entry, expected] of cases) {
    const parsed = parseWaivers(register([entry]), "2026-12-05");
    assert.deepEqual(parsed.waivers, []);
    assert.ok(
      parsed.errors.some((error) => error.startsWith("waiver 0: ") && error.includes(expected)),
      JSON.stringify(parsed.errors),
    );
  }
  assert.deepEqual(parseWaivers(register([waiver(), waiver()]), "2026-12-05").errors, [
    "waiver 1: repeats another waiver",
  ]);
});

void test("resolves dependencies through nested and parent node_modules directories", () => {
  const { packages } = lock({
    "node_modules/a/node_modules/b": { version: "1.0.0", dev: true },
    "node_modules/a/node_modules/b/node_modules/c": { version: "1.0.0", dev: true },
  });
  assert.equal(
    resolveDependency(packages, "node_modules/a/node_modules/b", "c"),
    "node_modules/a/node_modules/b/node_modules/c",
  );
  assert.equal(
    resolveDependency(packages, "node_modules/a/node_modules/b/node_modules/c", "minimatch"),
    "node_modules/minimatch",
  );
  assert.equal(
    resolveDependency(packages, "node_modules/@scope/tool", "glob"),
    "node_modules/@scope/tool/node_modules/glob",
  );
  assert.equal(
    resolveDependency(packages, "node_modules/eslint", "minimatch"),
    "node_modules/eslint/node_modules/minimatch",
  );
  assert.equal(resolveDependency(packages, "", "absent"), undefined);
});

void test("accepts only the waived development copy resolved by its one tool", () => {
  assert.deepEqual(judgeAudit(report(), 1, lock(), active()), {
    errors: [],
    accepted: [
      "GHSA-c859-jr93-m5j4 node_modules/minimatch",
      "GHSA-g3hv-75wg-m249 node_modules/minimatch",
    ],
  });
  const clean = {
    auditReportVersion: 2,
    vulnerabilities: {},
    metadata: { vulnerabilities: { total: 0 } },
  };
  assert.deepEqual(judgeAudit(clean, 0, lock(), []), { errors: [], accepted: [] });
});

void test("refuses unreadable reports and exits that contradict them", () => {
  const unreadable = "npm audit returned no version 2 report for a readable lock";
  for (const [candidate, candidateLock] of [
    [undefined, lock()],
    [{ ...(report() as object), auditReportVersion: 1 }, lock()],
    [{ auditReportVersion: 2, metadata: { vulnerabilities: { total: 0 } } }, lock()],
    [{ auditReportVersion: 2, vulnerabilities: {} }, lock()],
    [{ auditReportVersion: 2, vulnerabilities: {}, metadata: {} }, lock()],
    [report(), undefined],
    [report(), { packages: [] }],
  ] as [unknown, unknown][]) {
    assert.deepEqual(judgeAudit(candidate, 1, candidateLock, []), {
      errors: [unreadable],
      accepted: [],
    });
  }
  assert.deepEqual(judgeAudit(report(), 0, lock(), active()).errors, [
    "npm audit exit 0 disagrees with its 2 findings",
  ]);
  const clean = {
    auditReportVersion: 2,
    vulnerabilities: {},
    metadata: { vulnerabilities: { total: 0 } },
  };
  assert.deepEqual(judgeAudit(clean, null, lock(), []).errors, [
    "npm audit exit null disagrees with its 0 findings",
  ]);
});

void test("refuses every finding that no active waiver covers and every unused waiver", () => {
  assert.deepEqual(judgeAudit(report(), 1, lock(), []).errors, [
    "minimatch GHSA-g3hv-75wg-m249 at node_modules/minimatch has no active waiver",
    "minimatch GHSA-c859-jr93-m5j4 at node_modules/minimatch has no active waiver",
    "typedoc at node_modules/typedoc: carries minimatch on an unwaived path",
  ]);
  const extra = active([
    waiver(),
    waiver({ advisory: "GHSA-c859-jr93-m5j4" }),
    waiver({ advisory: "GHSA-3g3m-2fjr-6pw4" }),
  ]);
  assert.deepEqual(judgeAudit(report(), 1, lock(), extra).errors, [
    "waiver GHSA-3g3m-2fjr-6pw4 node_modules/minimatch matches no audit finding; remove it",
  ]);
  const odd = report() as { vulnerabilities: Record<string, Record<string, unknown>> };
  odd.vulnerabilities["glob"] = {
    name: "glob",
    via: [7, { url: "https://example.invalid/1" }],
    nodes: ["node_modules/glob"],
  };
  odd.vulnerabilities["empty"] = { name: "empty", via: [], nodes: ["node_modules/empty"] };
  odd.vulnerabilities["nodeless"] = { name: "nodeless", via: ["minimatch"], nodes: [] };
  odd.vulnerabilities["text"] = { name: "text", via: "minimatch", nodes: "node_modules/text" };
  odd.vulnerabilities["scalar"] = 7 as unknown as Record<string, unknown>;
  assert.deepEqual(judgeAudit(odd, 1, lock(), active()).errors, [
    "empty: unreadable audit finding",
    "glob an unidentified advisory at node_modules/glob has no active waiver",
    "glob an unidentified advisory at node_modules/glob has no active waiver",
    "nodeless: unreadable audit finding",
    "scalar: unreadable audit finding",
    "text: unreadable audit finding",
  ]);
  const renamed = report() as { vulnerabilities: Record<string, Record<string, unknown>> };
  renamed.vulnerabilities["picomatch"] = {
    ...renamed.vulnerabilities["minimatch"],
    name: "picomatch",
  };
  assert.deepEqual(judgeAudit(renamed, 1, lock(), active()).errors, [
    "picomatch GHSA-g3hv-75wg-m249 at node_modules/minimatch has no active waiver",
    "picomatch GHSA-c859-jr93-m5j4 at node_modules/minimatch has no active waiver",
  ]);
});

void test("refuses a waived copy whose lock scope, version or requirers differ", () => {
  const single = active([waiver()]);
  const one = report(["GHSA-g3hv-75wg-m249"]);
  const failures = (changes: Record<string, unknown>): string[] =>
    judgeAudit(one, 1, lock(changes), single).errors.map((error) =>
      error.replace("GHSA-g3hv-75wg-m249: ", ""),
    );
  assert.deepEqual(failures({ "node_modules/minimatch": { version: "10.2.5", dev: true } }), [
    "node_modules/minimatch is not the development-only 10.2.6 copy",
  ]);
  assert.deepEqual(failures({ "node_modules/minimatch": { version: "10.2.6" } }), [
    "node_modules/minimatch is not the development-only 10.2.6 copy",
  ]);
  assert.deepEqual(failures({ "node_modules/minimatch": undefined }), [
    "node_modules/minimatch is not the development-only 10.2.6 copy",
    "node_modules/minimatch is resolved by nothing",
  ]);
  assert.deepEqual(
    failures({
      "node_modules/typedoc": { version: "0.28.20", dependencies: { minimatch: "^10" } },
    }),
    ["node_modules/typedoc is not a direct development-only tool"],
  );
  assert.deepEqual(failures({ "node_modules/typedoc": undefined }), [
    "node_modules/typedoc is not a direct development-only tool",
    "node_modules/minimatch is resolved by nothing",
  ]);
  assert.deepEqual(
    failures({
      "": { dependencies: { typedoc: "^0.28.20" }, devDependencies: { typedoc: "^0.28.20" } },
    }),
    ["node_modules/typedoc is not a direct development-only tool"],
  );
  assert.deepEqual(failures({ "": { dependencies: {} } }), [
    "node_modules/typedoc is not a direct development-only tool",
  ]);
  assert.deepEqual(failures({ "": undefined }), [
    "node_modules/typedoc is not a direct development-only tool",
  ]);
  assert.deepEqual(
    failures({ "": { devDependencies: { typedoc: "^0.28.20", minimatch: "^10" } } }),
    ["node_modules/minimatch is resolved by the project, node_modules/typedoc"],
  );
  assert.deepEqual(
    failures({
      "node_modules/vsce": { version: "3.0.0", dev: true, peerDependencies: { minimatch: "^10" } },
    }),
    ["node_modules/minimatch is resolved by node_modules/typedoc, node_modules/vsce"],
  );
});

void test("runs the plain npm audit in the editor directory and judges its output", async (context) => {
  const allocation = await mkdtemp(path.join(tmpdir(), "rigor-npm-audit-gate-"));
  context.after(async () => {
    await rm(allocation, { recursive: true, force: true });
  });
  const root = path.join(allocation, "repository");
  const editor = path.join(root, path.dirname(auditedLock));
  await mkdir(path.join(root, ".github"), { recursive: true });
  await mkdir(editor, { recursive: true });
  const cli = path.join(allocation, "npm-cli.mjs");
  const trace = path.join(allocation, "trace.json");
  const output = path.join(allocation, "output.txt");
  const status = path.join(allocation, "status.txt");
  await writeFile(
    cli,
    [
      'import { readFileSync, writeFileSync } from "node:fs";',
      `writeFileSync(${JSON.stringify(trace)}, JSON.stringify({ args: process.argv.slice(2), cwd: process.cwd() }));`,
      `process.stdout.write(readFileSync(${JSON.stringify(output)}, "utf8"));`,
      `process.exitCode = Number(readFileSync(${JSON.stringify(status)}, "utf8"));`,
      "",
    ].join("\n"),
  );
  const now = new Date("2026-12-05T00:30:00Z");
  await writeFile(
    path.join(root, waiverPath),
    register([waiver(), waiver({ advisory: "GHSA-c859-jr93-m5j4" })]),
  );
  await writeFile(path.join(root, auditedLock), JSON.stringify(lock()));
  await writeFile(output, JSON.stringify(report()));
  await writeFile(status, "1");
  assert.equal(auditGate(root, cli, now), 0);
  assert.deepEqual(JSON.parse(await readFile(trace, "utf8")), {
    args: ["audit", "--json"],
    cwd: editor,
  });
  assert.equal(auditGate(root, cli, new Date("2026-12-11T00:00:00Z")), 1);
  await writeFile(output, "npm error code ENOTFOUND");
  assert.equal(auditGate(root, cli, now), 1);
  await writeFile(output, JSON.stringify(report()));
  await rm(path.join(root, auditedLock));
  assert.equal(auditGate(root, cli, now), 1);
  await writeFile(path.join(root, auditedLock), JSON.stringify(lock()));
  await rm(path.join(root, waiverPath));
  assert.equal(auditGate(root, cli, now), 1);
  await writeFile(path.join(root, waiverPath), register([]));
  await writeFile(
    output,
    JSON.stringify({
      auditReportVersion: 2,
      vulnerabilities: {},
      metadata: { vulnerabilities: { total: 0 } },
    }),
  );
  await writeFile(status, "0");
  assert.equal(auditGate(root, cli, now), 0);
  assert.equal(auditGate(root, path.join(allocation, "absent-npm-cli.js"), now), 1);
});
