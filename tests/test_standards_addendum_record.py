# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of addendum generation records, their binding and their replay
"""Tests of addendum generation records against real repositories and the real generator."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from test_oscal_export import _lock as two_control_lock

from rigor_foundry.addendum_g import collect_addendum_inputs, generate_inputs, inspect_repository
from rigor_foundry.conformance import OUTPUTS, digest
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_addendum_record import (
    ADDENDUM_GENERATOR_MODULE,
    ADDENDUM_RECORD_SCHEMA,
    AddendumRecord,
    addendum_closure_sha256,
    closure_sha256,
    import_closure,
    parse_addendum_record,
)
from rigor_foundry.standards_generation import (
    GENERATION_RECORD_SCHEMA,
    SURFACE_INVENTORY_SCHEMA,
    GenerationInputs,
    GenerationRecordError,
    evaluate_generated,
    parse_record,
    resolve_generation,
)
from rigor_foundry.standards_record_fields import regular_blob_id, tree_entry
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
# The modules the addendum generator's identity covers, as reviewed; a new import
# into its closure must be reviewed here too.
REVIEWED_CLOSURE = (
    "adapter_profiles",
    "adapter_workspace",
    "addendum_g",
    "audit_primitives",
    "candidate_anchor",
    "condition_language",
    "conformance",
    "cra_policy",
    "effective_profile",
    "effective_profile_serialisation",
    "git_inventory",
    "git_isolation",
    "git_provenance",
    "ignored_inventory",
    "language_capabilities",
    "locked_repository",
    "lockfile_digests",
    "lockfile_json",
    "lockfile_kinds",
    "lockfile_manifest",
    "lockfile_model",
    "model_primitives",
    "models",
    "policy_models",
    "project_profile",
    "protocol_fields",
    "public_licence",
    "release_identity",
    "render_output",
    "rules",
    "settings_snapshot",
    "stable_reads",
    "standard_pack",
    "tool_versions",
    "trust",
    "trusted_executable",
    "windows_abi",
    "windows_directory_inventory",
    "windows_file_io",
    "windows_git",
    "windows_handles",
    "windows_ignored_inventory",
    "windows_permissions",
    "windows_process",
    "workflow_yaml",
)


def _document(root: Path) -> dict[str, Any]:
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


def _build(tmp_path: Path, extra: dict[str, bytes] | None = None) -> Addendum:
    """Commit the inputs, then the addendum's outputs generated from them, and describe both."""
    repository = GitRepository.create(tmp_path / "example")
    (repository.root / ".gitignore").unlink()
    for path, data in {**FILES, **(extra or {})}.items():
        repository.write_bytes(path, data)
    source = repository.commit()
    inputs = collect_addendum_inputs(repository.root, _document(repository.root))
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


@pytest.fixture
def addendum(tmp_path: Path) -> Addendum:
    """Return a repository whose committed addendum outputs regenerate exactly."""
    return _build(tmp_path)


def test_a_bound_addendum_record_replays_exactly_but_is_never_authorised(
    addendum: Addendum,
) -> None:
    """Bind, replay and cover the addendum's outputs, and leave owner and authority unverified."""
    part, record, codes = addendum.judge()
    assert (record["replayed"], record["bound"], record["authorised"]) == (True, True, False)
    assert (record["generator"], record["owner"]) == (ADDENDUM_GENERATOR_MODULE, "unverified")
    assert (record["problems"], record["mismatches"]) == ([], [])
    assert all(not paths for paths in part["coverage"].values())
    assert codes == [
        "surfaces-inventory-unpinned",
        "surfaces-generation-records-unpinned",
        "surfaces-output-owner-unverified",
        "surfaces-output-authority-unverified",
    ]
    # The README is the one input the generator rewrites: the audited commit holds
    # the output, not the source blob, and the record still binds.
    assert addendum.tree.blob("README.md") == addendum.outputs["README.md"] != FILES["README.md"]


def test_an_input_changed_after_the_source_revision_is_stale(addendum: Addendum) -> None:
    """Refuse a record whose input file is no longer the same blob at the audited commit."""
    addendum.repository.write_bytes("LICENSE", b"changed")
    addendum.recommit()
    _part, record, codes = addendum.judge()
    assert record["problems"] == ["LICENSE changed after the source revision"]
    assert (record["bound"], record["replayed"]) == (False, False)
    assert "surfaces-regeneration-mismatch" in codes


def test_the_recorded_files_are_exactly_the_declared_ones(addendum: Addendum) -> None:
    """Report a declared file the record leaves out and a recorded file nothing declares."""
    addendum.repository.write_bytes("extra.md", b"extra")
    addendum.recommit()
    blobs = addendum.record["inputs"]["blobs"]
    blobs[:] = [entry for entry in blobs if entry["path"] != "CONTRIBUTING.md"]
    blobs.append({"path": "extra.md", "blob_id": "1" * 40})
    blobs.sort(key=lambda entry: entry["path"])
    _part, record, _codes = addendum.judge()
    assert record["problems"] == [
        "the declared input CONTRIBUTING.md is not recorded",
        "the recorded input extra.md is not declared",
        "extra.md is not the recorded regular blob at the source revision",
    ]


def test_a_wrong_blob_id_is_not_bound(addendum: Addendum) -> None:
    """Refuse a record that names another blob than the source revision holds."""
    for entry in addendum.record["inputs"]["blobs"]:
        if entry["path"] == "LICENSE":
            entry["blob_id"] = addendum.blob("SECURITY.md")
    _part, record, _codes = addendum.judge()
    assert record["problems"] == [
        "LICENSE is not the recorded regular blob at the source revision"
    ]


def test_a_pylock_at_the_source_revision_must_be_recorded(tmp_path: Path) -> None:
    """Declare pylock.toml from the source revision, not from what the record holds."""
    built = _build(tmp_path, {"pylock.toml": b'lock-version = "1.0"\n'})
    assert any(entry["path"] == "pylock.toml" for entry in built.record["inputs"]["blobs"])
    assert built.judge()[1]["problems"] == []
    blobs = built.record["inputs"]["blobs"]
    blobs[:] = [entry for entry in blobs if entry["path"] != "pylock.toml"]
    assert built.judge()[1]["problems"] == ["the declared input pylock.toml is not recorded"]


def test_the_licence_text_of_a_public_project_must_be_recorded(tmp_path: Path) -> None:
    """Declare the text from the licence that the source revision names."""
    text = "LICENSES/LicenseRef-Own.txt"
    sources = {
        name: FILES[name].replace(b"Apache-2.0", b"LicenseRef-Own")
        for name in ("REUSE.toml", "pyproject.toml")
    }
    built = _build(tmp_path, {**sources, text: b"All rights reserved.\n"})
    assert built.judge()[1]["problems"] == []
    assert built.judge()[1]["replayed"] is True
    blobs = built.record["inputs"]["blobs"]
    blobs[:] = [entry for entry in blobs if entry["path"] != text]
    assert built.judge()[1]["problems"] == [f"the declared input {text} is not recorded"]


def test_a_pylock_that_is_not_a_regular_file_is_declared_and_refused(addendum: Addendum) -> None:
    """Declare a symlinked pylock.toml at the source and refuse it as a recorded input."""
    repository = addendum.repository
    repository.symlink("pylock.toml", "LICENSE")
    link = repository.commit()
    assert tree_entry(addendum.tree, link, "pylock.toml") is not None
    assert regular_blob_id(addendum.tree, link, "pylock.toml") is None
    addendum.reread()
    addendum.record["source_revision"] = link
    blobs = addendum.record["inputs"]["blobs"]
    link_id = repository.git_command("rev-parse", f"{link}:pylock.toml").stdout.strip()
    blobs.append({"path": "pylock.toml", "blob_id": link_id})
    blobs.sort(key=lambda entry: entry["path"])
    _part, record, _codes = addendum.judge()
    assert (
        "pylock.toml is not the recorded regular blob at the source revision"
        in (record["problems"])
    )
    assert "the declared input pylock.toml is not recorded" not in record["problems"]


def test_a_source_that_is_not_a_held_ancestor_binds_nothing(addendum: Addendum) -> None:
    """Refuse a record whose source revision the audited history does not hold."""
    addendum.record["source_revision"] = "f" * 40
    _part, record, _codes = addendum.judge()
    assert record["problems"] == [
        "the source revision is not a held ancestor of the audited commit"
    ]
    assert tree_entry(addendum.tree, "f" * 40, "README.md") is None


def test_another_repository_is_not_bound(addendum: Addendum) -> None:
    """Refuse a record or a document that names another repository."""
    addendum.record["repository"] = "other"
    addendum.record["inputs"]["document"]["repository"] = "example/other"
    _part, record, _codes = addendum.judge()
    assert record["problems"] == [
        "the record repository is not the audited repository",
        "the document repository is not the audited repository",
    ]
    addendum.record["repository"] = "example"
    addendum.record["inputs"]["document"]["repository"] = 5
    _part, record, _codes = addendum.judge()
    assert record["problems"] == ["the document repository is not the audited repository"]


def test_another_generator_closure_is_never_replayed(addendum: Addendum) -> None:
    """Refuse to replay a record made by other code than this RIGOR's addendum closure."""
    addendum.record["generator"]["closure_sha256"] = "0" * 64
    _part, record, _codes = addendum.judge()
    assert record["replayed"] is False
    assert record["problems"] == ["the record's generator is not this RIGOR's addendum module"]


def test_a_document_the_generator_refuses_is_a_mismatch(addendum: Addendum) -> None:
    """Report the generator's own refusal of a bound record's document."""
    addendum.record["inputs"]["document"]["scan"]["revision"] = "a" * 40
    _part, record, codes = addendum.judge()
    assert record["bound"] is True
    [mismatch] = record["mismatches"]
    assert mismatch.startswith("the generator refuses the recorded inputs: ")
    assert mismatch.endswith("the scan belongs to another repository, commit or profile lock")
    assert "surfaces-regeneration-mismatch" in codes


def test_the_record_dispatches_on_its_schema(addendum: Addendum) -> None:
    """Parse an addendum record as one, a conformance record as one, and refuse malformed JSON."""
    parsed = parse_record(addendum.record_bytes())
    assert isinstance(parsed, AddendumRecord)
    assert parsed.blobs[0] == (".github/workflows/ci.yml", addendum.blob(WORKFLOW_PATH))
    other = copy.deepcopy(addendum.record)
    other["schema_version"] = GENERATION_RECORD_SCHEMA
    with pytest.raises(GenerationRecordError, match="must be an object with exactly"):
        parse_record(json.dumps(other).encode())
    with pytest.raises(GenerationRecordError):
        parse_record(b"{")


def _changed(record: dict[str, Any], path: tuple[str, ...], value: object) -> bytes:
    """Return the record's bytes with the member at ``path`` replaced or, for ``...``, deleted."""
    changed = copy.deepcopy(record)
    target = changed
    for name in path[:-1]:
        target = target[name]
    if value is ...:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return json.dumps(changed).encode()


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("schema_version",), "rigor.other.v1", "the record schema must be"),
        (("outputs",), ["README.md"], "the record outputs must be exactly"),
        (("outputs",), "README.md", "the record outputs must be exactly"),
        (("generator", "code_sha256"), "0" * 64, "generator must be an object"),
        (("generator", "closure_sha256"), "0" * 63, "the generator closure digest is malformed"),
        (("inputs", "metadata"), {}, "inputs must be an object"),
        (("inputs", "document"), [], "the scanner document must be an object"),
        (("inputs", "blobs"), {}, "the recorded input files must be a list"),
        (("inputs", "blobs"), [{"path": "LICENSE"}], "each recorded input file must be"),
        (("inputs", "blobs"), [{"path": 5, "blob_id": "1" * 40}], "a recorded input path is"),
        (
            ("inputs", "blobs"),
            [{"path": ".git/config", "blob_id": "1" * 40}],
            "a recorded input path is refused: private or relative path",
        ),
        (
            ("inputs", "blobs"),
            [{"path": "a b", "blob_id": "1" * 40}],
            "a recorded input path is refused",
        ),
        (("inputs", "blobs"), [{"path": "LICENSE", "blob_id": "x"}], "a recorded blob id is"),
        (
            ("inputs", "blobs"),
            [{"path": "b", "blob_id": "1" * 40}, {"path": "a", "blob_id": "1" * 40}],
            "ascending path order",
        ),
        (
            ("inputs", "blobs"),
            [{"path": "a", "blob_id": "1" * 40}, {"path": "a", "blob_id": "2" * 40}],
            "ascending path order",
        ),
        (("repository",), ..., "the addendum generation record must be an object"),
    ],
)
def test_a_malformed_addendum_record_is_refused(
    addendum: Addendum, path: tuple[str, ...], value: object, message: str
) -> None:
    """Refuse every malformed member at every depth, with its own reason."""
    with pytest.raises(GenerationRecordError, match=message):
        parse_addendum_record(_changed(addendum.record, path, value))


def test_malformed_json_is_refused_as_a_record() -> None:
    """Refuse bytes that are not one JSON document."""
    with pytest.raises(GenerationRecordError):
        parse_addendum_record(b"[1,")


def test_the_closure_is_the_reviewed_one_and_its_digest_is_recomputed() -> None:
    """Hold the addendum generator's closure to the reviewed modules and recompute its digest."""
    package = resources.files("rigor_foundry")
    sources = {
        item.name.removesuffix(".py"): item.read_bytes()
        for item in package.iterdir()
        if item.name.endswith(".py")
    }
    assert import_closure(sources, "addendum_g") == REVIEWED_CLOSURE
    lines = "".join(
        f"{name}.py {hashlib.sha256(sources[name]).hexdigest()}\n" for name in REVIEWED_CLOSURE
    )
    assert addendum_closure_sha256() == hashlib.sha256(lines.encode()).hexdigest()
    assert closure_sha256(sources, REVIEWED_CLOSURE) == addendum_closure_sha256()


def test_the_closure_follows_relative_imports_through_cycles() -> None:
    """Follow ``from .module import name`` transitively, once per module, and skip others."""
    sources = {
        "a": b"import os\nfrom os import path\nfrom .b import x\n",
        "b": b"from .a import y\nfrom .c import z\n",
        "c": b"def z() -> None:\n    from .a import y\n",
        "unused": b"",
    }
    assert import_closure(sources, "a") == ("a", "b", "c")


@pytest.mark.parametrize(
    ("source", "message"),
    [
        (b"from . import b\n", "a imports the package in a form not followed"),
        (b"from ..b import x\n", "a imports the package in a form not followed"),
        (b"from rigor_foundry.b import x\n", "a imports the package in a form not followed"),
        (b"from rigor_foundry import b\n", "a imports the package in a form not followed"),
        (b"import rigor_foundry.b\n", "a imports the package in a form not followed"),
        (b"import os, rigor_foundry\n", "a imports the package in a form not followed"),
        (b"from .missing import x\n", "the package holds no module missing"),
    ],
)
def test_the_closure_refuses_an_import_it_would_not_follow(source: bytes, message: str) -> None:
    """Refuse a package import in any form the closure does not follow, or a missing module."""
    with pytest.raises(ValueError, match=message):
        import_closure({"a": source, "b": b""}, "a")


def _init_outsiders(source: bytes) -> list[str]:
    """Return each statement of a package ``__init__`` that is not a docstring, import or list.

    The closure digest leaves the package ``__init__`` out because it may hold only
    its docstring, ``from .module import name`` statements and one ``__all__`` of
    names; anything else could run code the generator's identity does not cover. An
    ``if TYPE_CHECKING`` may choose between two lists of such imports.
    """
    outsiders: list[str] = []
    seen_all = False
    for index, node in enumerate(ast.parse(source).body):
        docstring = (
            index == 0
            and isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
        chosen = isinstance(node, ast.If) and ast.unparse(node.test) == "TYPE_CHECKING"
        imports = [*node.body, *node.orelse] if isinstance(node, ast.If) and chosen else [node]
        relative = all(
            isinstance(item, ast.ImportFrom) and item.level == 1 and bool(item.module)
            for item in imports
        )
        flag = ast.unparse(node) == "from typing import TYPE_CHECKING"
        names = (
            isinstance(node, ast.Assign)
            and [ast.unparse(target) for target in node.targets] == ["__all__"]
            and isinstance(node.value, ast.List | ast.Tuple)
            and all(
                isinstance(item, ast.Constant) and isinstance(item.value, str)
                for item in node.value.elts
            )
            and not seen_all
        )
        seen_all = seen_all or names
        if not (docstring or relative or flag or names):
            outsiders.append(ast.unparse(node).splitlines()[0])
    return outsiders


def test_the_package_init_left_out_of_the_closure_runs_nothing_else() -> None:
    """Hold the package ``__init__`` to its docstring, imports and one ``__all__``."""
    source = resources.files("rigor_foundry").joinpath("__init__.py").read_bytes()
    assert _init_outsiders(source) == []
    assert any(isinstance(node, ast.ImportFrom) for node in ast.parse(source).body)
    assert _init_outsiders(b"if TYPE_CHECKING:\n    from .a import b\n") == []


@pytest.mark.parametrize(
    ("source", "outsider"),
    [
        (b'"""Doc."""\nx = 1\n', "x = 1"),
        (b'"""Doc."""\nimport json\n', "import json"),
        (b'"""Doc."""\nfrom json import dumps\n', "from json import dumps"),
        (b'"""Doc."""\nfrom . import models\n', "from . import models"),
        (b'"""Doc."""\n"""Second."""\n', "'Second.'"),
        (b"print(1)\n", "print(1)"),
        (b'__all__ = ["a"]\n__all__ = ["b"]\n', "__all__ = ['b']"),
        (b"__all__ = [name for name in ()]\n", "__all__ = [name for name in ()]"),
        (b"__all__ = [1]\n", "__all__ = [1]"),
        (b"__all__ = names = []\n", "__all__ = names = []"),
        (b"if True:\n    from .a import b\n", "if True:"),
        (b"if TYPE_CHECKING:\n    import json\n", "if TYPE_CHECKING:"),
        (b"if TYPE_CHECKING:\n    from .a import b\nelse:\n    b = 1\n", "if TYPE_CHECKING:"),
        (b"from typing import TYPE_CHECKING as x\n", "from typing import TYPE_CHECKING as x"),
    ],
)
def test_any_other_statement_in_the_package_init_is_refused(source: bytes, outsider: str) -> None:
    """Report a statement the package ``__init__`` may not hold, by its first line."""
    assert _init_outsiders(source) == [outsider]


def test_public_cargo_inputs_follow_the_source_commit(tmp_path: Path) -> None:
    """Bind the package and its licence text to the source, even when a record omits them."""
    text = "LICENSES/LicenseRef-Own.txt"
    cargo = (
        FILES["pyproject.toml"]
        .replace(b"[project]", b"[package]")
        .replace(b"Apache-2.0", b"LicenseRef-Own")
    )
    built = _build(
        tmp_path,
        {
            "pyproject.toml": b"[tool.ruff]\n",
            "Cargo.toml": cargo,
            "REUSE.toml": FILES["REUSE.toml"].replace(b"Apache-2.0", b"LicenseRef-Own"),
            text: b"All rights reserved.\n",
        },
    )
    assert built.judge()[1]["replayed"] is True
    blobs = built.record["inputs"]["blobs"]
    for name in ("Cargo.toml", text):
        original = list(blobs)
        blobs[:] = [entry for entry in original if entry["path"] != name]
        assert built.judge()[1]["problems"] == [f"the declared input {name} is not recorded"]
        blobs[:] = original
    built.repository.write_bytes("Cargo.toml", cargo + b"\n")
    built.recommit()
    assert "Cargo.toml changed after the source revision" in built.judge()[1]["problems"]


def test_cargo_symlink_is_refused_at_collection_and_replay(addendum: Addendum) -> None:
    """Refuse a linked Cargo manifest even when a Python project is present."""
    repository = addendum.repository
    repository.symlink("Cargo.toml", "pyproject.toml")
    addendum.recommit()
    with pytest.raises(ValueError, match="not a committed regular file"):
        inspect_repository(repository.root)
    addendum.record["source_revision"] = addendum.tree.revision
    assert "the declared input Cargo.toml is not recorded" in addendum.judge()[1]["problems"]


def test_cargo_binary_binds_the_repository_name(tmp_path: Path) -> None:
    """Require an explicit package and a matching unique binary when the names differ."""
    repository = GitRepository.create(tmp_path / "native")
    for name, data in FILES.items():
        repository.write_bytes(name, data)
    repository.write_bytes("pyproject.toml", b"[tool.ruff]\n")
    repository.commit()
    with pytest.raises(ValueError, match="not a committed regular file"):
        inspect_repository(repository.root)
    package = b'[package]\nname="org-example"\nversion="0.0.0"\nlicense="Apache-2.0"\n'
    cargo = package + b'[[bin]]\nname="example"\n'
    repository.write_bytes("Cargo.toml", cargo)
    source = repository.commit()
    repository.write_bytes("Cargo.toml", b"[package]\n")
    meta = inspect_repository(repository.root)
    assert meta["files"]["Cargo.toml"] == digest(cargo)
    assert (meta["project"], meta["version"]) == ("org-example", "0.0.0")
    document = _document(repository.root)
    with pytest.raises(ValueError, match="repository mismatch"):
        generate_inputs(collect_addendum_inputs(repository.root, document))
    document["package"] = "other"
    with pytest.raises(ValueError, match="package mismatch"):
        generate_inputs(collect_addendum_inputs(repository.root, document))
    document["package"] = "org-example"
    assert set(generate_inputs(collect_addendum_inputs(repository.root, document))) == set(OUTPUTS)
    for manifest, reason in (
        (package, "ambiguous package"),
        (cargo + b'[[bin]]\nname="more"\n', "ambiguous package"),
        (b'bin=["example"]\n' + package, "invalid binary"),
        (package + b'[[bin]]\nname="other"\n', "repository mismatch"),
    ):
        repository.write_bytes("Cargo.toml", manifest)
        repository.commit()
        with pytest.raises(ValueError, match=reason):
            generate_inputs(collect_addendum_inputs(repository.root, document))
    assert inspect_repository(repository.root, revision=source) == meta


def test_dual_manifests_must_agree(tmp_path: Path) -> None:
    """Prefer the Python project while refusing conflicts and malformed release tables."""
    repository = GitRepository.create(tmp_path / "dual")
    for name, data in FILES.items():
        repository.write_bytes(name, data)
    cargo = FILES["pyproject.toml"].replace(b"[project]", b"[package]")
    for native in (cargo, b"[workspace]\n"):
        repository.write_bytes("Cargo.toml", native)
        repository.commit()
        assert inspect_repository(repository.root)["files"]["Cargo.toml"] == digest(native)
    for field in (b"example", b"1.0.0", b"Apache-2.0"):
        repository.write_bytes("Cargo.toml", cargo.replace(field, b"other"))
        repository.commit()
        with pytest.raises(ValueError, match="conflicting release manifests"):
            inspect_repository(repository.root)
    for python in (b"[project]\n", b"project = false\n"):
        repository.write_bytes("pyproject.toml", python)
        repository.commit()
        with pytest.raises(ValueError, match="invalid release table"):
            inspect_repository(repository.root)
