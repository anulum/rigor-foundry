// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — real artifact filesystem and compiler failure tests

/**
 * Keep every installation guard while exercising actual files and a real failed Node process.
 * Compiler failure here is not a fresh Windows build or a substitute native binding.
 */
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  checkArtifactParents,
  installArtifactMember,
  runNativeCompiler,
} from "../../scripts/native-artifact-operations.mjs";

void test("installation retains every ancestor and existing-byte guard with real filesystem operations", async (context) => {
  const allocation = await mkdtemp(path.join(tmpdir(), "rigor-artifact-operations-"));
  context.after(async () => {
    await rm(allocation, { recursive: true, force: true });
  });
  const editor = path.join(allocation, "editor");
  const payload = path.join(allocation, "payload");
  await mkdir(editor);
  await mkdir(payload);
  const member = "native/licence.txt";
  const original = await readFile(path.resolve(__dirname, "../../../../../LICENSE"));
  await mkdir(path.join(payload, "native"));
  await writeFile(path.join(payload, member), original, { flag: "wx" });
  await checkArtifactParents(editor, member);
  await installArtifactMember(payload, editor, member);
  await checkArtifactParents(editor, member);
  const before = (await stat(path.join(editor, member), { bigint: true })).mtimeNs;
  await installArtifactMember(payload, editor, member);
  assert.deepEqual(await readFile(path.join(editor, member)), original);
  assert.equal((await stat(path.join(editor, member), { bigint: true })).mtimeNs, before);
  await writeFile(path.join(editor, member), "caller-owned conflict");
  await assert.rejects(
    installArtifactMember(payload, editor, member),
    /existing native artifact destination differs/u,
  );
  assert.equal(await readFile(path.join(editor, member), "utf8"), "caller-owned conflict");
  await assert.rejects(installArtifactMember(payload, editor, "missing.txt"), { code: "ENOENT" });
  await writeFile(path.join(editor, "blocked"), "ordinary parent file", { flag: "wx" });
  await assert.rejects(
    checkArtifactParents(editor, "blocked/member.txt"),
    /native destination parent is not a real directory/u,
  );
  assert.equal(await readFile(path.join(editor, "blocked"), "utf8"), "ordinary parent file");
});

void test("a real missing compiler entry point propagates nonzero process failure", async (context) => {
  const allocation = await mkdtemp(path.join(tmpdir(), "rigor-native-compiler-failure-"));
  context.after(async () => {
    await rm(allocation, { recursive: true, force: true });
  });
  await writeFile(path.join(allocation, "retained"), "caller-owned", { flag: "wx" });
  assert.throws(
    () => {
      runNativeCompiler(allocation);
    },
    (error: unknown): boolean => {
      assert.ok(error instanceof Error && "status" in error);
      assert.equal(error.status, 1);
      return true;
    },
  );
  assert.equal(await readFile(path.join(allocation, "retained"), "utf8"), "caller-owned");
  await assert.rejects(readFile(path.join(allocation, "scripts/build-windows-native.mjs")), {
    code: "ENOENT",
  });
});
