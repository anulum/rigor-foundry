// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — npm advisory audit with expiring development waivers

/**
 * Run the plain npm audit of the committed extension lock and refuse every advisory finding.
 * Only an unexpired repository waiver for one development-only package copy, resolved by exactly one
 * development tool, accepts a finding, and every waiver must still match a finding.
 * @module
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

/** Longest span, in days, that one npm development waiver may cover. */
export const maxWaiverDays = 7;
/** Repository-relative waiver register shared with the dependency-waiver guard. */
export const waiverPath = ".github/dependency-waivers.json";
/** Repository-relative npm lock that this gate audits. */
export const auditedLock = "editors/vscode/package-lock.json";
/** Exact fields of one waiver entry. */
export const waiverFields = Object.freeze([
  "advisory",
  "ecosystem",
  "expires",
  "granted",
  "lock",
  "node",
  "package",
  "reason",
  "required_by",
  "version",
]);

const advisoryId = /^GHSA(?:-[a-z0-9]{4}){3}$/u;
const advisoryUrl = /^https:\/\/github\.com\/advisories\/(GHSA(?:-[a-z0-9]{4}){3})$/u;
const dayPattern = /^\d{4}-\d{2}-\d{2}$/u;
const dayMilliseconds = 86_400_000;
const dependencyGroups = ["dependencies", "optionalDependencies", "peerDependencies"];

/**
 * @typedef {object} Waiver - One accepted, expiring waiver for one advisory on one locked development package copy.
 * @property {string} advisory - GitHub advisory identifier.
 * @property {string} packageName - Name of the vulnerable package.
 * @property {string} node - Lock path of the one waived package copy.
 * @property {string} version - Locked version of that copy.
 * @property {string} requiredBy - Lock path of the one development tool that resolves the copy.
 * @property {string} expires - First UTC day on which the waiver no longer applies.
 */

/**
 * @typedef {object} WaiverRegister - Active waivers of a register and every refusal it caused.
 * @property {Waiver[]} waivers - Waivers that apply on the evaluated day.
 * @property {string[]} errors - Refusals of the register or of single waivers.
 */

/**
 * @typedef {object} AuditJudgement - Outcome of one audit report against the lock and the waivers.
 * @property {string[]} errors - Refused findings, lock disagreements and unused waivers.
 * @property {string[]} accepted - Sorted `advisory node` pairs that an active waiver accepted.
 */

/**
 * Locate the npm command-line program that ships beside a Node.js executable.
 * @param {string} execPath - Absolute path of the running Node.js executable.
 * @param {string} platform - Node.js platform name of that executable.
 * @returns {string} Path of the bundled `npm-cli.js` for the official distribution layout.
 */
export function npmCli(execPath, platform) {
  if (platform === "win32") {
    return path.win32.join(path.win32.dirname(execPath), "node_modules/npm/bin/npm-cli.js");
  }
  return path.posix.join(path.posix.dirname(execPath), "../lib/node_modules/npm/bin/npm-cli.js");
}

/**
 * Format the UTC calendar day of an instant.
 * @param {Date} instant - Evaluated instant.
 * @returns {string} The `YYYY-MM-DD` UTC day.
 */
export function utcDay(instant) {
  return instant.toISOString().slice(0, 10);
}

/**
 * Narrow a parsed JSON value to a plain object.
 * @param {unknown} value - Parsed JSON value.
 * @returns {Record<string, unknown> | undefined} The object, or `undefined` for any other value.
 */
function object(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? /** @type {Record<string, unknown>} */ (value)
    : undefined;
}

/**
 * Read a non-empty string field.
 * @param {Record<string, unknown>} entry - Parsed JSON object.
 * @param {string} field - Field name.
 * @returns {string} The trimmed value, or an empty string for any other value.
 */
function text(entry, field) {
  const value = entry[field];
  return typeof value === "string" ? value.trim() : "";
}

/**
 * Parse one exact calendar day.
 * @param {string} value - Candidate `YYYY-MM-DD` day.
 * @returns {number | undefined} UTC milliseconds of that day, or `undefined` when it is not one.
 */
function day(value) {
  if (!dayPattern.test(value)) return undefined;
  const time = Date.parse(value + "T00:00:00Z");
  return Number.isFinite(time) && utcDay(new Date(time)) === value ? time : undefined;
}

/**
 * Validate the waiver register and keep the waivers that apply on a given day.
 * @param {string} source - Register text.
 * @param {string} today - Current UTC day.
 * @returns {WaiverRegister} Active npm waivers and every refusal.
 */
export function parseWaivers(source, today) {
  /** @type {string[]} */
  const errors = [];
  /** @type {Waiver[]} */
  const waivers = [];
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(source);
  } catch {
    return { waivers, errors: ["dependency-waiver register is not JSON"] };
  }
  const document = object(parsed);
  if (
    document === undefined ||
    Object.keys(document).sort().join() !== "schema_version,waivers" ||
    document["schema_version"] !== "1.1" ||
    !Array.isArray(document["waivers"])
  ) {
    return {
      waivers,
      errors: ["dependency-waiver register must be {schema_version: '1.1', waivers: [...]}"],
    };
  }
  /** @type {Set<string>} */
  const seen = new Set();
  for (const [index, item] of /** @type {unknown[]} */ (document["waivers"]).entries()) {
    const entry = object(item);
    const label = `waiver ${String(index)}`;
    if (entry === undefined || Object.keys(entry).sort().join() !== waiverFields.join()) {
      errors.push(`${label}: needs exactly the fields ${waiverFields.join(", ")}`);
      continue;
    }
    const advisory = text(entry, "advisory");
    const packageName = text(entry, "package");
    const node = text(entry, "node");
    const version = text(entry, "version");
    const requiredBy = text(entry, "required_by");
    const expires = text(entry, "expires");
    const failures = [];
    if (entry["ecosystem"] !== "npm" || entry["lock"] !== auditedLock) {
      failures.push(`covers only the npm lock ${auditedLock}`);
    }
    if (!advisoryId.test(advisory)) failures.push("names no GitHub advisory identifier");
    if (!packageName || !version || !text(entry, "reason")) {
      failures.push("names no package, version or reason");
    }
    if (node !== "node_modules/" + packageName && !node.endsWith("/node_modules/" + packageName)) {
      failures.push("names no lock path of its package");
    }
    if (!requiredBy.startsWith("node_modules/")) failures.push("names no requiring lock path");
    const start = day(text(entry, "granted"));
    const end = day(expires);
    const span = start === undefined || end === undefined ? 0 : (end - start) / dayMilliseconds;
    if (span < 1 || span > maxWaiverDays) {
      failures.push(`must last 1 to ${String(maxWaiverDays)} days from its grant`);
    }
    const key = `${advisory} ${node}`;
    if (seen.has(key)) failures.push("repeats another waiver");
    seen.add(key);
    if (failures.length > 0) {
      errors.push(...failures.map((failure) => `${label}: ${failure}`));
    } else if (expires <= today) {
      errors.push(`${label}: ${advisory} on ${node} expired on ${expires}`);
    } else {
      waivers.push({ advisory, packageName, node, version, requiredBy, expires });
    }
  }
  return { waivers, errors };
}

/**
 * Resolve a dependency name from a lock path the way Node.js searches nested `node_modules`.
 * @param {Record<string, unknown>} packages - Lock `packages` table.
 * @param {string} from - Lock path of the requiring package; `""` is the project.
 * @param {string} name - Required package name.
 * @returns {string | undefined} Lock path of the resolved copy, or `undefined`.
 */
export function resolveDependency(packages, from, name) {
  let base = from;
  for (;;) {
    const candidate = (base === "" ? "" : base + "/") + "node_modules/" + name;
    if (Object.hasOwn(packages, candidate)) return candidate;
    if (base === "") return undefined;
    const parent = base.lastIndexOf("/node_modules/");
    base = parent < 0 ? "" : base.slice(0, parent);
  }
}

/**
 * List every lock path whose declared dependency on a name resolves to one copy.
 * @param {Record<string, unknown>} packages - Lock `packages` table.
 * @param {string} name - Package name.
 * @param {string} node - Lock path of the copy.
 * @returns {string[]} Sorted requiring lock paths; `""` is the project itself.
 */
function dependents(packages, name, node) {
  return Object.entries(packages)
    .filter(([from, value]) => {
      const entry = object(value) ?? {};
      const groups = from === "" ? [...dependencyGroups, "devDependencies"] : dependencyGroups;
      return (
        groups.some((group) => Object.hasOwn(object(entry[group]) ?? {}, name)) &&
        resolveDependency(packages, from, name) === node
      );
    })
    .map(([from]) => from)
    .sort();
}

/**
 * Check one waived finding against the lock: version, development scope and its single requirer.
 * @param {Record<string, unknown>} packages - Lock `packages` table.
 * @param {Waiver} waiver - Active waiver matching the finding.
 * @returns {string[]} Refusals; empty when the lock agrees with the waiver.
 */
function lockFailures(packages, waiver) {
  const copy = object(packages[waiver.node]);
  const tool = object(packages[waiver.requiredBy]);
  const project = object(packages[""]) ?? {};
  const toolName = waiver.requiredBy.slice(waiver.requiredBy.lastIndexOf("node_modules/") + 13);
  const production = dependencyGroups.some((group) =>
    Object.hasOwn(object(project[group]) ?? {}, toolName),
  );
  const failures = [];
  if (copy?.["version"] !== waiver.version || copy["dev"] !== true) {
    failures.push(`${waiver.node} is not the development-only ${waiver.version} copy`);
  }
  if (
    tool?.["dev"] !== true ||
    production ||
    !Object.hasOwn(object(project["devDependencies"]) ?? {}, toolName)
  ) {
    failures.push(`${waiver.requiredBy} is not a direct development-only tool`);
  }
  const requirers = dependents(packages, waiver.packageName, waiver.node);
  if (requirers.join() !== waiver.requiredBy) {
    const names = requirers.map((from) => from || "the project").join(", ");
    failures.push(`${waiver.node} is resolved by ${names || "nothing"}`);
  }
  return failures.map((failure) => `${waiver.advisory}: ${failure}`);
}

/**
 * Judge an npm audit report against the lock and the active waivers.
 * @param {unknown} report - Parsed `npm audit --json` output.
 * @param {number | null} status - Exit status of that audit.
 * @param {unknown} lock - Parsed lock document.
 * @param {Waiver[]} waivers - Active waivers.
 * @returns {AuditJudgement} Refusals and accepted `advisory node` pairs.
 */
export function judgeAudit(report, status, lock, waivers) {
  const audit = object(report);
  const vulnerabilities = object(audit?.["vulnerabilities"]);
  const total = object(object(audit?.["metadata"])?.["vulnerabilities"])?.["total"];
  const packages = object(object(lock)?.["packages"]);
  if (
    audit?.["auditReportVersion"] !== 2 ||
    vulnerabilities === undefined ||
    typeof total !== "number" ||
    packages === undefined
  ) {
    return {
      errors: ["npm audit returned no version 2 report for a readable lock"],
      accepted: [],
    };
  }
  if (status !== (total === 0 ? 0 : 1)) {
    return {
      errors: [`npm audit exit ${String(status)} disagrees with its ${String(total)} findings`],
      accepted: [],
    };
  }
  const active = new Map(waivers.map((waiver) => [`${waiver.advisory} ${waiver.node}`, waiver]));
  /** @type {string[]} */
  const errors = [];
  /** @type {Set<string>} */
  const used = new Set();
  for (const name of Object.keys(vulnerabilities).sort()) {
    const entry = object(vulnerabilities[name]) ?? {};
    const via = entry["via"];
    const nodes = entry["nodes"];
    if (!Array.isArray(via) || via.length === 0 || !Array.isArray(nodes) || nodes.length === 0) {
      errors.push(`${name}: unreadable audit finding`);
      continue;
    }
    for (const item of /** @type {unknown[]} */ (via)) {
      for (const node of /** @type {unknown[]} */ (nodes).map(String)) {
        if (typeof item === "string") {
          const carried = waivers.some(
            (waiver) => waiver.packageName === item && waiver.requiredBy === node,
          );
          if (!carried) errors.push(`${name} at ${node}: carries ${item} on an unwaived path`);
          continue;
        }
        const advisory = object(item);
        const match = advisoryUrl.exec(String(advisory?.["url"]));
        const waiver = match === null ? undefined : active.get(`${String(match[1])} ${node}`);
        if (match === null || waiver?.packageName !== name) {
          const id = match === null ? "an unidentified advisory" : String(match[1]);
          errors.push(`${name} ${id} at ${node} has no active waiver`);
          continue;
        }
        errors.push(...lockFailures(packages, waiver));
        used.add(`${waiver.advisory} ${waiver.node}`);
      }
    }
  }
  for (const key of active.keys()) {
    if (!used.has(key)) errors.push(`waiver ${key} matches no audit finding; remove it`);
  }
  return { errors, accepted: [...used].sort() };
}

/**
 * Run the complete gate: register, plain `npm audit --json` of the extension lock and judgement.
 * @param {string} root - Repository root.
 * @param {string} cli - npm command-line program run by the current Node.js executable.
 * @param {Date} now - Evaluation instant.
 * @returns {number} Process exit code: 0 only when every finding is waived and every waiver is used.
 */
export function auditGate(root, cli, now) {
  let source = "";
  try {
    source = readFileSync(path.join(root, waiverPath), "utf8");
  } catch {
    // An unreadable register is refused below as not JSON.
  }
  const register = parseWaivers(source, utcDay(now));
  const errors = [...register.errors];
  /** @type {string[]} */
  let accepted = [];
  if (existsSync(cli)) {
    const run = spawnSync(process.execPath, [cli, "audit", "--json"], {
      cwd: path.join(root, path.dirname(auditedLock)),
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
      shell: false,
      timeout: 300_000,
      windowsHide: true,
    });
    /** @type {unknown} */
    let report;
    /** @type {unknown} */
    let lock;
    try {
      report = JSON.parse(run.stdout);
      lock = JSON.parse(readFileSync(path.join(root, auditedLock), "utf8"));
    } catch {
      // A missing report or lock is refused by the judgement as an unreadable report.
    }
    const judged = judgeAudit(report, run.status, lock, register.waivers);
    errors.push(...judged.errors);
    accepted = judged.accepted;
  } else {
    errors.push(`npm command-line program not found: ${cli}`);
  }
  const expiry = new Map(
    register.waivers.map((item) => [`${item.advisory} ${item.node}`, item.expires]),
  );
  for (const key of accepted)
    process.stdout.write(`waived until ${String(expiry.get(key))}: ${key}\n`);
  for (const error of errors) process.stderr.write(`npm audit gate: ${error}\n`);
  return errors.length === 0 ? 0 : 1;
}
