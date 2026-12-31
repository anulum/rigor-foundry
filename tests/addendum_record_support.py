# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a real repository with a generation record
"""Commit the addendum's inputs and outputs and describe both in a generation record."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from repository_audit_git_repository import GitRepository
from test_oscal_export import _lock as two_control_lock

from rigor_foundry.addendum_g import collect_addendum_inputs, generate_inputs, inspect_repository
from rigor_foundry.conformance import OUTPUTS, digest
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_addendum_record import (
    ADDENDUM_GENERATOR_MODULE,
    ADDENDUM_RECORD_SCHEMA,
    addendum_closure_sha256,
)
from rigor_foundry.standards_generation import (
    SURFACE_INVENTORY_SCHEMA,
    GenerationInputs,
    evaluate_generated,
    resolve_generation,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

WORKFLOW = b"name: Checks\non: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
WORKFLOW_PATH = ".github/workflows/ci.yml"
FILES = {
    "README.md": b'![badge](badge.svg)\n<p align="center">\n<a>\n<img src="protoscience_logo.svg">\n</a></p>\n',
    "LICENSE": b"Apache",
    "REUSE.toml": b'[[annotations]]\npath=["**"]\nSPDX-License-Identifier="Apache-2.0"\n',
    "SECURITY.md": b"report",
    "CONTRIBUTING.md": b'{"value":"99%"}',
    WORKFLOW_PATH: WORKFLOW,
    "pyproject.toml": b'[project]\nname="example"\nversion="1.0.0"\nlicense="Apache-2.0"\n',
}


def scanner_document(root: Path) -> dict[str, Any]:
    """Return a two-control scanner document for the repository's current commit."""
    meta = inspect_repository(root)
    lock, _ = two_control_lock()
    subject = {"revision": meta["revision"], "repository": "example/example"}
    rows = [
        {
            "control": "core/app-security",
            "category": "standard",
            "name": "Example standard",
            "topic": "example",
            "status": "conformance-tested",
            "path": "SECURITY.md",
            "sha256": meta["files"]["SECURITY.md"],
        },
        {
            "control": "core/numerics",
            "category": "practice",
            "name": "Checks",
            "topic": "checks",
            "status": "enforced in CI",
            "path": "CONTRIBUTING.md",
            "sha256": meta["files"]["CONTRIBUTING.md"],
            "openssf": {"ids": ["test"], "no_counterpart": None},
            "ssdf": {"ids": ["PW.8.2"], "no_counterpart": None},
        },
    ]
    job = {
        **subject,
        "job": "check",
        "workflow": WORKFLOW_PATH,
        "workflow_sha256": digest(WORKFLOW),
        "url": "https://github.com/example/example/actions/runs/1/job/2",
        "conclusion": "success",
    }
    return {
        "repository": "example/example",
        "visibility": "public",
        "settings_snapshot": {
            "schema_version": "rigor.tier0.snapshot.v2",
            **subject,
            "remote": {"visibility": "public"},
        },
        "date": "2026-12-12",
        "receipts": [digest(b"receipt")],
        "deployable_and_sellable": False,
        "rehearsal": False,
        "targets": {"SLSA level 3": "open"},
        "lock": lock.to_dict(),
        "scan": {**subject, "lock_digest": lock.lock_digest, "claims": rows},
        "ci": {row["control"]: job.copy() for row in rows},
    }


@dataclass
class Addendum:
    """A real repository with the addendum's committed outputs, inventory and record."""

    repository: GitRepository
    tree: CommittedTree
    source: str
    outputs: dict[str, bytes]
    inventory: dict[str, Any]
    record: dict[str, Any]

    def recommit(self) -> None:
        """Commit the work tree and move the tree and the inventory to the new commit."""
        self.repository.commit()
        self.reread()

    def reread(self) -> None:
        """Move the tree and the inventory to the repository's current commit."""
        self.tree = read_committed_tree(
            GitRunner(), "example", self.repository.root, RepoKind.FLAGSHIP
        )
        self.inventory["commit_sha"] = self.tree.revision

    def blob(self, path: str) -> str:
        """Return the blob id of ``path`` at the source revision."""
        return self.repository.git_command("rev-parse", f"{self.source}:{path}").stdout.strip()

    def record_bytes(self) -> bytes:
        """Return the record's bytes, bound to the current inventory."""
        record = copy.deepcopy(self.record)
        inventory = json.dumps(self.inventory).encode()
        record["inventory_sha256"] = hashlib.sha256(inventory).hexdigest()
        return json.dumps(record).encode()

    def judge(self) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
        """Return the generated part, its one record and the reason codes."""
        inventory, parsed = resolve_generation(
            GenerationInputs(json.dumps(self.inventory).encode(), None, (self.record_bytes(),), ())
        )
        part, reasons = evaluate_generated(
            self.tree, repository="example", inventory=inventory, records=parsed
        )
        decoded = json.loads(json.dumps(part))
        return decoded, decoded["records"][0], [reason["code"] for reason in reasons]


def build_addendum(tmp_path: Path, extra: dict[str, bytes] | None = None) -> Addendum:
    """Commit the inputs, then the addendum's outputs generated from them, and describe both."""
    repository = GitRepository.create(tmp_path / "example")
    (repository.root / ".gitignore").unlink()
    for path, data in {**FILES, **(extra or {})}.items():
        repository.write_bytes(path, data)
    source = repository.commit()
    inputs = collect_addendum_inputs(repository.root, scanner_document(repository.root))
    outputs = generate_inputs(inputs)
    for path, data in outputs.items():
        repository.write_bytes(path, data)
    repository.commit()
    tree = read_committed_tree(GitRunner(), "example", repository.root, RepoKind.FLAGSHIP)
    inventory = {
        "schema_version": SURFACE_INVENTORY_SCHEMA,
        "repository": "example",
        "commit_sha": tree.revision,
        "entries": [
            {"path": path, "kind": "tracked-generated", "sha256": digest(data)}
            for path, data in sorted(outputs.items())
        ],
    }
    built = Addendum(repository, tree, source, outputs, inventory, {})
    built.record = {
        "schema_version": ADDENDUM_RECORD_SCHEMA,
        "repository": "example",
        "inventory_sha256": "0" * 64,
        "outputs": sorted(OUTPUTS),
        "source_revision": source,
        "generator": {
            "module": ADDENDUM_GENERATOR_MODULE,
            "version": "1.0.0",
            "closure_sha256": addendum_closure_sha256(),
        },
        "inputs": {
            "document": inputs.document,
            "blobs": [
                {"path": path, "blob_id": built.blob(path)} for path in sorted(inputs.blobs)
            ],
        },
    }
    return built
