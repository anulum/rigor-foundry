# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Addendum G repository evidence adapter
"""Stage evidence-bound surfaces in a new private directory without publishing."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from .conformance import PRACTICE, STANDARD, Claim, digest, encode, render
from .effective_profile import EffectiveProfileLock
from .model_primitives import require_digest
from .workflow_yaml import parse_workflow_yaml

Row = dict[str, Any]


def _unique(pairs: list[tuple[str, object]]) -> Row:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _match(value: str, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("invalid release field")
    return value


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, check=True, timeout=30
    ).stdout


def _read(root: Path, revision: str, path: str) -> bytes:
    _match(path, r"[.a-zA-Z0-9_-]+(?:/[.a-zA-Z0-9_-]+)*")
    if set(path.split("/")) & {".", "..", "internal", ".git", ".coordination"}:
        raise ValueError("private or relative path")
    if not _git(root, "ls-tree", revision, "--", path).startswith(
        (b"100644 blob ", b"100755 blob ")
    ):
        raise ValueError("not a committed regular file")
    return _git(root, "show", revision + ":" + path)


def _annotation_licenses(text: str, baseline: str) -> dict[str, str]:
    annotations = tomllib.loads(text)["annotations"]
    lines = [
        n
        for n, line in enumerate(text.splitlines(), 1)
        if re.fullmatch(r"\s*\[\[\s*annotations\s*\]\]\s*(?:#.*)?", line)
    ]
    licenses: dict[str, str] = {}
    found = False
    for line, item in zip(lines, annotations, strict=True):
        value = item["SPDX-License-Identifier"]
        parts = value if isinstance(value, list) else [value]
        if not parts:
            raise ValueError("empty licence list")
        identifiers = [_match(part, r"[a-zA-Z0-9._()+ -]+") for part in parts]
        found |= baseline in identifiers
        licenses[str(line)] = ", ".join(identifiers)
    if not found:
        raise ValueError("missing baseline in REUSE annotations")
    return licenses


def _project_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def inspect_repository(root: Path, *, revision: str | None = None) -> Row:
    """Read the committed project metadata and document bytes without using the work tree."""
    ref = "HEAD" if revision is None else _match(revision, r"[0-9a-f]{40}")
    rev = _match(_git(root, "rev-parse", ref + "^{commit}").decode().strip(), r"[0-9a-f]{40}")
    if revision is not None and revision != rev:
        raise ValueError("expected a commit ID")
    manifest = _read(root, rev, "pyproject.toml")
    project = tomllib.loads(manifest.decode())["project"]
    files = {
        name: digest(_read(root, rev, name))
        for name in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md")
    }
    files["pyproject.toml"] = digest(manifest)
    if _git(root, "ls-tree", rev, "--", "pylock.toml"):
        files["pylock.toml"] = digest(_read(root, rev, "pylock.toml"))
    reuse = _read(root, rev, "REUSE.toml")
    files["REUSE.toml"] = digest(reuse)
    licenses = _annotation_licenses(reuse.decode(), project["license"])
    return {
        "annotations": licenses,
        "revision": rev,
        "project": _match(project["name"], r"[A-Za-z0-9_.-]+"),
        "version": _match(project["version"], r"[A-Za-z0-9.+-]+"),
        "license": _match(project["license"], r"[a-zA-Z0-9._-]+"),
        "files": files,
    }


def _ci_link(root: Path, meta: Row, job: Row) -> str:
    path = _match(job["workflow"], r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml")
    config = _read(root, meta["revision"], path)
    jobs = parse_workflow_yaml(config.decode()).mapping()["jobs"].mapping()
    if (
        job["job"] not in jobs
        or job["workflow_sha256"] != digest(config)
        or job["conclusion"] != "success"
    ):
        raise ValueError("VAL-30 missing or unsuccessful job")
    if job["revision"] != meta["revision"] or job["repository"] != meta["repository"]:
        raise ValueError("VAL-30 wrong CI subject")
    return _match(
        job["url"],
        r"https://github\.com/"
        + re.escape(meta["repository"])
        + r"/actions/runs/[1-9][0-9]*/job/[1-9][0-9]*",
    )


def _claim(root: Path, meta: Row, row: Row, jobs: Row) -> Claim:
    name = _match(row["name"], r"[A-Za-z0-9][A-Za-z0-9 .+()-]{0,95}")
    topic = _match(row["topic"], r"[a-z0-9][a-z0-9-]{0,49}")
    category, status = row["category"], row["status"]
    if status not in {"standard": STANDARD, "practice": PRACTICE}[category]:
        raise ValueError("VAL-30 unsupported status")
    path = row["path"]
    proof = _read(root, meta["revision"], path)
    if digest(proof) != row["sha256"]:
        raise ValueError("VAL-30 missing source proof")
    link = path
    if status in ("enforced in CI", "conformance-tested"):
        link = _ci_link(root, meta, jobs[row["control"]])
    detail = ""
    if status == "planned":
        detail = _match(row["stage"], r"development|pilot|production|release")
    if status == "measured":
        detail = _match(row["value"], r"[0-9]+(?:\.[0-9]+)?(?:%| ms| s| bytes)?")
        if json.loads(proof, object_pairs_hook=_unique)["value"] != detail:
            raise ValueError("VAL-30 measurement mismatch")
    if status == "certified" and not path.lower().endswith((".pdf", ".pem")):
        raise ValueError("VAL-30 certificate required")
    mapping = ""
    if category == "practice":
        mapping = (
            _match(row["openssf"], r"[a-z][a-z0-9_-]{0,63}")
            + " / "
            + _match(row["ssdf"], r"(?:PO|PS|PW|RV)\d+\.\d+")
        )
    return Claim(name, status, link, topic, mapping, detail)


def generate(root: Path, document: Row, *, revision: str | None = None) -> dict[str, bytes]:
    """Validate a trusted scanner export against the lock, Git and exact CI result set."""
    meta = inspect_repository(root, revision=revision)
    repo = _match(document["repository"], r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
    if _project_key(repo.split("/")[1]) != _project_key(meta["project"]):
        raise ValueError("repository mismatch")
    lock = EffectiveProfileLock.from_dict(document["lock"])
    scan = document["scan"]
    if (
        scan["repository"] != repo
        or scan["revision"] != meta["revision"]
        or scan["lock_digest"] != lock.lock_digest
    ):
        raise ValueError("VAL-30 stale scan")
    receipts = document["receipts"]
    if not isinstance(receipts, list) or not receipts:
        raise ValueError("missing receipts")
    visibility = _match(document["visibility"], "public|private")
    if type(document["deployable_and_sellable"]) is not bool:
        raise ValueError("invalid stage")
    if meta["license"].startswith("LicenseRef-") and visibility != "private":
        raise ValueError("private licence requires private staging")
    meta.update(
        input_sha256=digest(encode(document)),
        repository=repo,
        visibility=visibility,
        date=date.fromisoformat(document["date"]).isoformat(),
        lock_digest=lock.lock_digest,
        receipts=sorted(require_digest(r, "receipt") for r in receipts),
        regulatory="Pending determination."
        if document["deployable_and_sellable"]
        else "Not yet applicable.",
    )
    controls = {c.control.control_id: c for c in lock.controls if c.applicable}
    rows = scan["claims"]
    if (
        not controls
        or {row["control"] for row in rows} != set(controls)
        or len(controls) != len(rows)
    ):
        raise ValueError("VAL-30 incomplete control mapping")
    required = {
        r["control"] for r in rows if r["status"] in ("enforced in CI", "conformance-tested")
    }
    if not isinstance(document["ci"], dict) or set(document["ci"]) != required:
        raise ValueError("VAL-30 inconsistent CI coverage")
    groups: dict[str, list[Claim]] = {"standard": [], "practice": []}
    for row in sorted(rows, key=lambda r: r["control"]):
        control = controls[row["control"]]
        if row["status"] != "planned" and (
            control.active_waiver_ids
            or control.risk_acceptance_waiver_ids
            or control.missing_adapter_ids
        ):
            raise ValueError("VAL-30 incomplete control")
        groups[row["category"]].append(_claim(root, meta, row, document["ci"]))
    if not all(groups.values()) or len(
        {c.name.casefold() for group in groups.values() for c in group}
    ) != len(rows):
        raise ValueError("VAL-30 inconsistent claims")
    return render(
        meta, _read(root, meta["revision"], "README.md"), groups["standard"], groups["practice"]
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Publish no files on refusal and never overwrite a repository."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if (
            args.output.exists()
            or args.output.is_symlink()
            or args.output.resolve().is_relative_to(args.root.resolve())
        ):
            raise ValueError("new external directory required")
        files = generate(args.root, json.loads(args.input.read_bytes(), object_pairs_hook=_unique))
        with TemporaryDirectory(dir=args.output.parent) as stage:
            target = Path(stage) / "outputs"
            target.mkdir(mode=0o700)
            for name, data in files.items():
                (target / name).write_bytes(data)
            target.rename(args.output)
    except (
        ValueError,
        AttributeError,
        KeyError,
        TypeError,
        RecursionError,
        OSError,
        subprocess.SubprocessError,
    ):
        print("VAL-30 refused input or destination", file=sys.stderr)
        return 2
    print("Staged only. A trusted hybrid signature and release verification are required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
