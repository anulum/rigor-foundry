# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — generation records of the addendum generator, bound to their source
"""Read a generation record of the addendum generator, and bind it to its source.

An addendum generation record (``rigor.standards.addendum-generation-record.v1``)
states how RIGOR's addendum generator, ``rigor_foundry.addendum_g``, produced the
six conformance outputs. It names the source revision, the generator's module,
version and import-closure digest, the scanner document, and the Git blob id of
every committed file the generator read for that document.

The record holds no file's bytes. The audit reads each one from the source
revision of the audited repository, so a record binds only when:

- the source revision is a held ancestor of the audited commit;
- the record and the document name the audited repository;
- the recorded files are exactly those :func:`rigor_foundry.addendum_g.declared_paths`
  names for the document, ``pylock.toml`` included when the source revision has one;
- each is the regular blob the record names at the source revision; and
- each is still that blob at the audited commit, except ``README.md``, which the
  generator rewrites, so its replay judges it.

The generator's identity is the digest of its package-internal import closure, so
a record made by other code is not replayed.
"""

from __future__ import annotations

import ast
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from importlib import resources
from typing import Final

from .addendum_g import AddendumInputs, conformance_inputs, declared_paths, input_path
from .conformance import OUTPUTS, ConformanceInputs
from .jcs import load_json_document
from .release_identity import has_no_package, package_manifest
from .standards_record_fields import (
    COMMIT,
    HEX64,
    GenerationRecordError,
    record_object,
    record_text,
    regular_blob_id,
    tree_entry,
)
from .tier0_repository import CommittedTree, RepositoryError

ADDENDUM_RECORD_SCHEMA: Final = "rigor.standards.addendum-generation-record.v1"
ADDENDUM_GENERATOR_MODULE: Final = "rigor_foundry.addendum_g"
PACKAGE: Final = "rigor_foundry"


@dataclass(frozen=True)
class AddendumRecord:
    """A parsed generation record of the addendum generator."""

    sha256: str
    repository: str
    inventory_sha256: str
    source_revision: str
    generator_module: str
    generator_version: str
    generator_closure_sha256: str
    document: Mapping[str, object]
    blobs: tuple[tuple[str, str], ...]


def _leaves_package(node: ast.AST) -> bool:
    """Return whether a node imports the package in a form other than ``from .module``."""
    if isinstance(node, ast.ImportFrom):
        return bool(node.level) or (node.module or "").split(".")[0] == PACKAGE
    if isinstance(node, ast.Import):
        return any(alias.name.split(".")[0] == PACKAGE for alias in node.names)
    return False


def import_closure(sources: Mapping[str, bytes], root: str) -> tuple[str, ...]:
    """Return the package modules ``root`` imports, transitively, ``root`` included.

    Only ``from .module import name`` is followed. The package's ``__init__``
    runs on any import but is not part of the closure: the generator reads none
    of its names, and a test holds it to its docstring, imports and one
    ``__all__``.

    Parameters
    ----------
    sources : Mapping[str, bytes]
        Each top-level module of the package, by name, with its source bytes.
    root : str
        The module whose closure is wanted.

    Returns
    -------
    tuple[str, ...]
        The module names, sorted.

    Raises
    ------
    ValueError
        When a module of the closure is not in ``sources``, or imports the
        package in any other form, which the closure would not follow.
    """
    seen: set[str] = set()
    pending = [root]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        if name not in sources:
            raise ValueError(f"the package holds no module {name}")
        seen.add(name)
        for node in ast.walk(ast.parse(sources[name])):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                pending.append(node.module)
            elif _leaves_package(node):
                raise ValueError(f"{name} imports the package in a form not followed")
    return tuple(sorted(seen))


def closure_sha256(sources: Mapping[str, bytes], names: tuple[str, ...]) -> str:
    """Return the digest of the named modules' sources.

    It is the SHA-256 of one line per module, in the order given, each holding
    the module's file name, a space, the SHA-256 of its bytes and a line feed.

    Parameters
    ----------
    sources : Mapping[str, bytes]
        The package's top-level modules, by name, with their source bytes.
    names : tuple[str, ...]
        The modules of the closure.

    Returns
    -------
    str
        The hexadecimal digest.
    """
    lines = "".join(f"{name}.py {hashlib.sha256(sources[name]).hexdigest()}\n" for name in names)
    return hashlib.sha256(lines.encode()).hexdigest()


def addendum_closure_sha256() -> str:
    """Return the digest of the addendum generator's import closure, as packaged.

    Returns
    -------
    str
        :func:`closure_sha256` of :func:`import_closure` of ``addendum_g`` over
        the package's top-level modules.
    """
    package = resources.files(PACKAGE)
    sources = {
        item.name.removesuffix(".py"): item.read_bytes()
        for item in package.iterdir()
        if item.name.endswith(".py")
    }
    return closure_sha256(sources, import_closure(sources, "addendum_g"))


def _blobs(value: object) -> tuple[tuple[str, str], ...]:
    """Return the recorded input files, in strictly ascending path order."""
    if not isinstance(value, list):
        raise GenerationRecordError("the recorded input files must be a list")
    blobs: list[tuple[str, str]] = []
    for item in value:
        entry = record_object(item, frozenset({"path", "blob_id"}), "each recorded input file")
        path = record_text(entry["path"], "a recorded input path")
        try:
            input_path(path)
        except ValueError as error:
            raise GenerationRecordError(f"a recorded input path is refused: {error}") from error
        blobs.append((path, record_text(entry["blob_id"], "a recorded blob id", COMMIT)))
    paths = [path for path, _blob in blobs]
    if paths != sorted(set(paths)):
        raise GenerationRecordError("the recorded input files must be in ascending path order")
    return tuple(blobs)


def parse_addendum_record(data: bytes) -> AddendumRecord:
    """Return a validated generation record of the addendum generator.

    Parameters
    ----------
    data : bytes
        The record's bytes.

    Returns
    -------
    AddendumRecord
        The repository, the inventory it belongs to, the source revision, the
        generator's identity, the scanner document and every recorded file.

    Raises
    ------
    GenerationRecordError
        When the bytes are not a record of the schema, a member is missing or
        extra, the outputs are not exactly the generator's six, a recorded file
        is malformed or repeated, or a value is malformed.
    """
    try:
        document = load_json_document(data, label="generation record")
    except ValueError as error:
        raise GenerationRecordError(str(error)) from error
    names = frozenset(
        {
            "schema_version",
            "repository",
            "inventory_sha256",
            "outputs",
            "source_revision",
            "generator",
            "inputs",
        }
    )
    raw = record_object(document, names, "the addendum generation record")
    if raw["schema_version"] != ADDENDUM_RECORD_SCHEMA:
        raise GenerationRecordError(f"the record schema must be {ADDENDUM_RECORD_SCHEMA}")
    outputs = raw["outputs"]
    if not isinstance(outputs, list) or sorted(str(item) for item in outputs) != sorted(OUTPUTS):
        raise GenerationRecordError(f"the record outputs must be exactly {sorted(OUTPUTS)}")
    generator = record_object(
        raw["generator"], frozenset({"module", "version", "closure_sha256"}), "generator"
    )
    inputs = record_object(raw["inputs"], frozenset({"document", "blobs"}), "inputs")
    scanner = inputs["document"]
    if not isinstance(scanner, dict):
        raise GenerationRecordError("the scanner document must be an object")
    return AddendumRecord(
        sha256=hashlib.sha256(data).hexdigest(),
        repository=record_text(raw["repository"], "the record repository"),
        inventory_sha256=record_text(
            raw["inventory_sha256"], "the record inventory digest", HEX64
        ),
        source_revision=record_text(raw["source_revision"], "the source revision", COMMIT),
        generator_module=record_text(generator["module"], "the generator module"),
        generator_version=record_text(generator["version"], "the generator version"),
        generator_closure_sha256=record_text(
            generator["closure_sha256"], "the generator closure digest", HEX64
        ),
        document=scanner,
        blobs=_blobs(inputs["blobs"]),
    )


def _git(tree: CommittedTree, *arguments: str) -> bytes:
    """Return what Git prints about the audited repository."""
    try:
        return tree.runner.run(tree.path, "-c", f"safe.directory={tree.path}", *arguments).stdout
    except RuntimeError as error:
        raise RepositoryError(f"git {arguments[0]} failed in {tree.name}: {error}") from error


def addendum_binding(tree: CommittedTree, record: AddendumRecord, repository: str) -> list[str]:
    """Return why an addendum record is not bound to its source and to the audited subject.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository at its revision.
    record : AddendumRecord
        The record.
    repository : str
        The audited repository's name.

    Returns
    -------
    list[str]
        Each way the record is not bound; empty when it is.

    Raises
    ------
    RepositoryError
        When Git fails to read the committed tree.
    """
    source = record.source_revision
    if not tree.contains_commit(source) or not tree.is_ancestor(source, tree.revision):
        return ["the source revision is not a held ancestor of the audited commit"]
    problems: list[str] = []
    if record.repository.casefold() != repository.casefold():
        problems.append("the record repository is not the audited repository")
    named = record.document.get("repository")
    if not isinstance(named, str) or named.rsplit("/", 1)[-1].casefold() != repository.casefold():
        problems.append("the document repository is not the audited repository")
    recorded = {path for path, _blob in record.blobs}
    pylock = tree_entry(tree, source, "pylock.toml") is not None
    manifest = tree.blob_at(source, "pyproject.toml") or b""
    cargo = None
    if tree_entry(tree, source, "Cargo.toml") is not None:
        cargo = tree.blob_at(source, "Cargo.toml") or b""
    if has_no_package(manifest, cargo):
        found = package_manifest(partial(_git, tree), source)
        if found is not None:
            problems.append(f"{found} states a package that the generator does not read")
    declared = declared_paths(record.document, pylock=pylock, manifest=manifest, cargo=cargo)
    problems += [
        f"the declared input {path} is not recorded" for path in sorted(declared - recorded)
    ]
    problems += [
        f"the recorded input {path} is not declared" for path in sorted(recorded - declared)
    ]
    for path, blob in record.blobs:
        if regular_blob_id(tree, source, path) != blob:
            problems.append(f"{path} is not the recorded regular blob at the source revision")
        elif path != "README.md" and regular_blob_id(tree, tree.revision, path) != blob:
            problems.append(f"{path} changed after the source revision")
    return problems


def addendum_conformance_inputs(tree: CommittedTree, record: AddendumRecord) -> ConformanceInputs:
    """Return the conformance inputs the addendum generator derives from a bound record.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository, which holds the record's source revision.
    record : AddendumRecord
        A record :func:`addendum_binding` binds.

    Returns
    -------
    ConformanceInputs
        The metadata, the source README and the checked claim rows.

    Raises
    ------
    ValueError
        When the generator refuses the recorded document or files.
    RepositoryError
        When Git fails to read the committed tree.
    """
    source = record.source_revision
    blobs = {path: tree.blob_at(source, path) or b"" for path, _blob in record.blobs}
    return conformance_inputs(AddendumInputs(source, dict(record.document), blobs))


__all__ = [
    "ADDENDUM_GENERATOR_MODULE",
    "ADDENDUM_RECORD_SCHEMA",
    "AddendumRecord",
    "addendum_binding",
    "addendum_closure_sha256",
    "addendum_conformance_inputs",
    "closure_sha256",
    "import_closure",
    "parse_addendum_record",
]
