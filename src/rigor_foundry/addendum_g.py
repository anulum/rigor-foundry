# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Addendum G repository evidence adapter
"""Stage evidence-bound surfaces in a new private directory without publishing.

The generator reads one typed object, :class:`AddendumInputs`: the commit, the
scanner document and exactly the committed files :func:`declared_paths` names for
that document. :func:`collect_addendum_inputs` is the only reader of Git; the
generator itself opens no file and runs no command, so a recorded set of inputs
regenerates the same bytes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Final

from .conformance import (
    PRACTICE,
    STANDARD,
    Claim,
    ConformanceInputs,
    ConformanceMetadata,
    digest,
    encode,
    own_licences,
    render_inputs,
)
from .effective_profile import EffectiveProfileLock
from .git_provenance import GitRunner
from .language_capabilities import language_titles
from .model_primitives import require_digest
from .public_licence import (
    captured_visibility,
    declared_licence_texts,
    refuse_open_source_claims,
    require_public_licence,
)
from .workflow_yaml import parse_workflow_yaml

Row = dict[str, Any]
# The files every addendum reads, whatever the document says.
_FIXED: Final = (
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "REUSE.toml",
    "SECURITY.md",
    "pyproject.toml",
)
_CI_STATUSES: Final = frozenset({"enforced in CI", "conformance-tested"})
_PATH: Final = r"[.a-zA-Z0-9_-]+(?:/[.a-zA-Z0-9_-]+)*"
_PRIVATE: Final = frozenset({".", "..", "internal", ".git", ".coordination"})
# The identifiers as their sources write them, and the words that give a reason.
_COUNTERPARTS: Final = {
    "openssf": r"[a-z][A-Za-z0-9_-]{0,63}",
    "ssdf": r"(?:PO|PS|PW|RV)\.[0-9]+\.[0-9]+",
}
_REASON: Final = r"[A-Za-z0-9][A-Za-z0-9 ,.:;()_-]{0,199}"
# Names as the bodies of standards write them, such as "ISO/IEC 29110: Entry Profile", but no
# address.
CLAIM_NAME: Final = r"(?!.*//)[A-Za-z0-9][A-Za-z0-9 .,:/&#+()-]{0,119}"
CLAIM_TOPIC: Final = r"[a-z0-9][a-z0-9-]{0,49}"
CLAIM_STAGE: Final = r"development|pilot|production|release"


@dataclass(frozen=True)
class AddendumInputs:
    """Everything the addendum generator reads: its complete, typed input declaration.

    ``blobs`` maps each committed regular file the generator may read, of those
    :func:`declared_paths` names for ``document``, to its bytes at ``revision``.
    """

    revision: str
    document: Row
    blobs: Mapping[str, bytes]


def _unique(pairs: list[tuple[str, object]]) -> Row:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _match(value: object, pattern: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("invalid release field")
    return value


def _git(root: Path, *args: str) -> bytes:
    return GitRunner().run(root, *args).stdout


def input_path(path: str) -> str:
    """Return a committed path the generator may read, or refuse a private or malformed one.

    Parameters
    ----------
    path : str
        A path from the root of the tree, ``/``-separated.

    Returns
    -------
    str
        The path.

    Raises
    ------
    ValueError
        When the path is malformed, relative, or has a private segment.
    """
    _match(path, _PATH)
    if set(path.split("/")) & _PRIVATE:
        raise ValueError("private or relative path")
    return path


def _read(root: Path, revision: str, path: str) -> bytes:
    input_path(path)
    if not _git(root, "ls-tree", revision, "--", path).startswith(
        (b"100644 blob ", b"100755 blob ")
    ):
        raise ValueError("not a committed regular file")
    return _git(root, "show", revision + ":" + path)


def _blob(inputs: AddendumInputs, path: str) -> bytes:
    """Return a declared input's bytes, refusing a path the inputs do not hold."""
    if input_path(path) not in inputs.blobs:
        raise ValueError("not a committed regular file")
    return inputs.blobs[path]


def declared_paths(
    document: Mapping[str, Any], *, pylock: bool, manifest: bytes, cargo: bytes | None = None
) -> frozenset[str]:
    """Return every committed file the generator reads for a document.

    Parameters
    ----------
    document : Mapping[str, Any]
        The scanner document; its claim proofs and the workflows of its CI claims
        are read, besides the fixed files.
    pylock : bool
        Whether the commit holds ``pylock.toml``, which is then read too.
    manifest : bytes
        The committed ``pyproject.toml``, empty when there is none. For a public
        document the texts of its ``LicenseRef-`` licences are read too.
    cargo : bytes | None, default=None
        The committed root Cargo manifest, or None when the path is absent.

    Returns
    -------
    frozenset[str]
        The paths. Malformed entries are left out here; the generator refuses
        them, in its own order, when it reads them.
    """
    paths = set(_FIXED) | ({"pylock.toml"} if pylock else set())
    if document.get("visibility") == "public":
        paths |= declared_licence_texts(manifest)
    if cargo is not None:
        paths.add("Cargo.toml")
        if document.get("visibility") == "public":
            paths |= declared_licence_texts(cargo, table="package")
    return frozenset(paths | _claim_paths(document))


def _claim_paths(document: Mapping[str, Any]) -> set[str]:
    """Collect proof files and workflows for the declared claims."""
    paths: set[str] = set()
    scan = document.get("scan")
    jobs = document.get("ci")
    rows = scan.get("claims") if isinstance(scan, dict) else None
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        if isinstance(row.get("path"), str):
            paths.add(row["path"])
        job = jobs.get(row.get("control")) if isinstance(jobs, dict) else None
        workflow = job.get("workflow") if isinstance(job, dict) else None
        if row.get("status") in _CI_STATUSES and isinstance(workflow, str):
            paths.add(workflow)
    return paths


def _resolve(root: Path, revision: str | None) -> str:
    """Return the commit to read, ``HEAD`` unless a full commit id is given."""
    ref = "HEAD" if revision is None else _match(revision, r"[0-9a-f]{40}")
    rev = _match(_git(root, "rev-parse", ref + "^{commit}").decode().strip(), r"[0-9a-f]{40}")
    if revision is not None and revision != rev:
        raise ValueError("expected a commit ID")
    return rev


def collect_addendum_inputs(
    root: Path, document: Mapping[str, Any], *, revision: str | None = None
) -> AddendumInputs:
    """Read exactly the committed files the generator will read for a document.

    Parameters
    ----------
    root : Path
        The repository.
    document : Mapping[str, Any]
        The scanner document.
    revision : str | None
        A full commit id, or ``None`` for ``HEAD``.

    Returns
    -------
    AddendumInputs
        The commit, the document and every declared path that is a committed
        regular file there. A path that is not is left out, and the generator
        refuses it when it reads it.

    Raises
    ------
    ValueError
        When the revision is not a full commit id of the repository, or
        ``pylock.toml`` is present but not a committed regular file.
    """
    rev = _resolve(root, revision)
    pylock = bool(_git(root, "ls-tree", rev, "--", "pylock.toml"))
    manifest = b""
    with suppress(ValueError):
        manifest = _read(root, rev, "pyproject.toml")
    cargo = None
    if _git(root, "ls-tree", rev, "--", "Cargo.toml"):
        cargo = _read(root, rev, "Cargo.toml")
    blobs: dict[str, bytes] = {}
    paths = declared_paths(document, pylock=pylock, manifest=manifest, cargo=cargo)
    for path in sorted(paths):
        try:
            blobs[path] = _read(root, rev, path)
        except ValueError:
            if path == "pylock.toml":
                raise
    return AddendumInputs(rev, dict(document), blobs)


def _project_licenses(expression: object) -> tuple[str, ...]:
    """Return the licences of a project, which an expression may join with ``AND``.

    Parameters
    ----------
    expression : object
        The project's licence as the manifest holds it, such as ``Apache-2.0 AND MIT``.

    Returns
    -------
    tuple[str, ...]
        The licences in their order.

    Raises
    ------
    ValueError
        When the value is not a text, or holds anything but licence identifiers and
        ``AND``. A choice with ``OR``, an exception and brackets are refused.
    """
    if not isinstance(expression, str):
        raise ValueError("invalid release field")
    return tuple(_match(part, r"[a-zA-Z0-9._-]+") for part in expression.split(" AND "))


def _annotation_licenses(text: str, baseline: tuple[str, ...]) -> dict[str, str]:
    annotations = tomllib.loads(text)["annotations"]
    lines = [
        n
        for n, line in enumerate(text.splitlines(), 1)
        if re.fullmatch(r"\s*\[\[\s*annotations\s*\]\]\s*(?:#.*)?", line)
    ]
    licenses: dict[str, str] = {}
    found: set[str] = set()
    for line, item in zip(lines, annotations, strict=True):
        value = item["SPDX-License-Identifier"]
        parts = value if isinstance(value, list) else [value]
        if not parts:
            raise ValueError("empty licence list")
        identifiers = [_match(part, r"[a-zA-Z0-9._()+ -]+") for part in parts]
        found.update(identifiers)
        licenses[str(line)] = ", ".join(identifiers)
    if not found.issuperset(baseline):
        raise ValueError("missing baseline in REUSE annotations")
    return licenses


def project_key(name: str) -> str:
    """Return the comparison key shared by the scanner and the document generator.

    Parameters
    ----------
    name : str
        The package, binary or repository name without its owner.

    Returns
    -------
    str
        The lowercase name with each run of dots, underscores and hyphens
        replaced by one hyphen.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def _release_table(data: Row, name: str) -> Row:
    """Require literal release fields in the selected manifest table."""
    row = data.get(name)
    if not isinstance(row, dict) or not {"name", "version", "license"} <= row.keys():
        raise ValueError("invalid release table")
    return row


def _release(inputs: AddendumInputs) -> Row:
    """Use Python metadata when present and require agreement across manifests."""
    python = tomllib.loads(_blob(inputs, "pyproject.toml").decode())
    if "project" not in python:
        return _release_table(tomllib.loads(_blob(inputs, "Cargo.toml").decode()), "package")
    project = _release_table(python, "project")
    if "Cargo.toml" in inputs.blobs:
        cargo = tomllib.loads(inputs.blobs["Cargo.toml"].decode())
        if "package" in cargo:
            package = _release_table(cargo, "package")
            if any(project[k] != package[k] for k in ("name", "version", "license")):
                raise ValueError("conflicting release manifests")
    return project


def _repository_project(inputs: AddendumInputs, project: str) -> str:
    """Bind a distinct package name to an explicit scanner field and one Cargo binary."""
    if "package" not in inputs.document:
        return project
    if inputs.document["package"] != project:
        raise ValueError("package mismatch")
    cargo = tomllib.loads(_blob(inputs, "Cargo.toml").decode())
    package = _release_table(cargo, "package")
    binaries = cargo.get("bin")
    if package["name"] != project or not isinstance(binaries, list) or len(binaries) != 1:
        raise ValueError("ambiguous package repository")
    binary = binaries[0]
    if not isinstance(binary, dict):
        raise ValueError("invalid binary")
    return _match(binary.get("name", ""), r"[A-Za-z0-9_.-]+")


def _metadata(inputs: AddendumInputs) -> Row:
    """Return the committed project metadata from the declared inputs."""
    manifest = _blob(inputs, "pyproject.toml")
    project = _release(inputs)
    files = {
        name: digest(_blob(inputs, name))
        for name in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md")
    }
    files["pyproject.toml"] = digest(manifest)
    if "Cargo.toml" in inputs.blobs:
        files["Cargo.toml"] = digest(inputs.blobs["Cargo.toml"])
    if "pylock.toml" in inputs.blobs:
        files["pylock.toml"] = digest(inputs.blobs["pylock.toml"])
    reuse = _blob(inputs, "REUSE.toml")
    files["REUSE.toml"] = digest(reuse)
    baseline = _project_licenses(project["license"])
    licenses = _annotation_licenses(reuse.decode(), baseline)
    return {
        "annotations": licenses,
        "revision": inputs.revision,
        "project": _match(project["name"], r"[A-Za-z0-9_.-]+"),
        "version": _match(project["version"], r"[A-Za-z0-9.+-]+"),
        "license": " AND ".join(baseline),
        "files": files,
    }


def inspect_repository(root: Path, *, revision: str | None = None) -> Row:
    """Read the committed project metadata and document bytes without using the work tree."""
    return _metadata(collect_addendum_inputs(root, {}, revision=revision))


def _ci_link(inputs: AddendumInputs, meta: Row, job: Row) -> str:
    path = _match(job["workflow"], r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml")
    config = _blob(inputs, path)
    jobs = parse_workflow_yaml(config.decode()).mapping()["jobs"].mapping()
    if (
        job["job"] not in jobs
        or job["workflow_sha256"] != digest(config)
        or job["conclusion"] != "success"
    ):
        raise ValueError("the CI job of a claim is missing, changed or did not succeed")
    if job["revision"] != meta["revision"] or job["repository"] != meta["repository"]:
        raise ValueError("the CI job of a claim ran on another commit or repository")
    return _match(
        job["url"],
        r"https://github\.com/"
        + re.escape(meta["repository"])
        + r"/actions/runs/[1-9][0-9]*/job/[1-9][0-9]*",
    )


def _counterparts(row: Row, source: str) -> str:
    """Return a practice's counterparts in one source, or the reason that it has none.

    Parameters
    ----------
    row : Row
        The practice's claim. Its ``source`` holds ``ids`` and ``no_counterpart``, as
        the standards registry does.
    source : str
        ``openssf`` or ``ssdf``.

    Returns
    -------
    str
        The identifiers, or ``no counterpart:`` with the reason.

    Raises
    ------
    ValueError
        When the claim has neither identifiers nor a reason, has both, repeats an
        identifier, or one of them is malformed.
    """
    mapping = row[source]
    if (
        not isinstance(mapping, dict)
        or set(mapping) != {"ids", "no_counterpart"}
        or not isinstance(mapping["ids"], list)
    ):
        raise ValueError("the counterparts of a practice are malformed")
    ids = [_match(identifier, _COUNTERPARTS[source]) for identifier in mapping["ids"]]
    reason = mapping["no_counterpart"]
    if bool(ids) is (reason is not None) or len(set(ids)) != len(ids):
        raise ValueError("a practice needs distinct counterparts or the reason for none")
    return ", ".join(ids) if ids else "no counterpart: " + _match(reason, _REASON)


def _claim(inputs: AddendumInputs, meta: Row, row: Row, jobs: Row) -> Claim:
    name = _match(row["name"], CLAIM_NAME)
    topic = _match(row["topic"], CLAIM_TOPIC)
    category, status = row["category"], row["status"]
    if status not in {"standard": STANDARD, "practice": PRACTICE}[category]:
        raise ValueError("a claim has an unsupported status")
    sources = _COUNTERPARTS if category == "practice" else ()
    mapping = " / ".join(_counterparts(row, source) for source in sources)
    languages = f" for {language_titles(row['languages'])}" if "languages" in row else ""
    if languages and (category == "standard" or status == "planned"):
        raise ValueError("only a proven practice names its languages")
    if status == "planned":
        if "path" in row or "sha256" in row:
            raise ValueError("a planned claim cannot name a proof")
        stage = _match(row["stage"], CLAIM_STAGE)
        return Claim(name, status, "", topic, mapping, stage)
    path = row["path"]
    proof = _blob(inputs, path)
    if digest(proof) != row["sha256"]:
        raise ValueError("the proof of a claim differs from its recorded digest")
    link = path
    if status in ("enforced in CI", "conformance-tested"):
        link = _ci_link(inputs, meta, jobs[row["control"]])
    detail = ""
    if status == "measured":
        detail = _match(row["value"], r"[0-9]+(?:\.[0-9]+)?(?:%| ms| s| bytes)?")
        if json.loads(proof, object_pairs_hook=_unique)["value"] != detail:
            raise ValueError("the measured value differs from the value in its proof")
    if status == "certified" and not path.lower().endswith((".pdf", ".pem")):
        raise ValueError("a certified claim needs a certificate as a PDF or PEM file")
    return Claim(name, status, link, topic, mapping, (detail + languages).strip())


def generate(root: Path, document: Row, *, revision: str | None = None) -> dict[str, bytes]:
    """Validate a trusted scanner export against the lock, Git and exact CI result set."""
    return generate_inputs(collect_addendum_inputs(root, document, revision=revision))


def generate_inputs(inputs: AddendumInputs) -> dict[str, bytes]:
    """Return the addendum's outputs from one complete, typed input declaration.

    Parameters
    ----------
    inputs : AddendumInputs
        The commit, the scanner document and the declared committed files.

    Returns
    -------
    dict[str, bytes]
        The six conformance outputs.

    Raises
    ------
    ValueError
        When the inputs hold a file the document does not declare, or the
        document, the files or the lock do not support the claims.
    """
    return render_inputs(conformance_inputs(inputs))


def _own_public_licences(
    inputs: AddendumInputs, meta: Row, repo: str, visibility: str
) -> tuple[str, ...]:
    """Return a public project's own licences, held against the captured visibility."""
    captured = None
    if "settings_snapshot" in inputs.document:
        captured = captured_visibility(
            inputs.document["settings_snapshot"], repository=repo, revision=meta["revision"]
        )
        if captured != visibility:
            raise ValueError("the settings snapshot contradicts the visibility")
    own = own_licences(meta["license"]) if visibility == "public" else ()
    if own:
        require_public_licence(own, captured, inputs.blobs)
    return own


def _claim_groups(
    inputs: AddendumInputs, meta: Row, lock: EffectiveProfileLock
) -> dict[str, list[Claim]]:
    """Return the checked claims of the scan, one for each applicable control of the lock."""
    document = inputs.document
    controls = {c.control.control_id: c for c in lock.controls if c.applicable}
    rows = document["scan"]["claims"]
    if (
        not controls
        or {row["control"] for row in rows} != set(controls)
        or len(controls) != len(rows)
    ):
        raise ValueError("the claims do not cover each applicable control exactly once")
    required = {
        r["control"] for r in rows if r["status"] in ("enforced in CI", "conformance-tested")
    }
    if not isinstance(document["ci"], dict) or set(document["ci"]) != required:
        raise ValueError("the CI jobs do not match the claims that CI proves")
    groups: dict[str, list[Claim]] = {"standard": [], "practice": []}
    for row in sorted(rows, key=lambda r: r["control"]):
        control = controls[row["control"]]
        if row["status"] != "planned" and (
            control.active_waiver_ids
            or control.risk_acceptance_waiver_ids
            or control.missing_adapter_ids
        ):
            raise ValueError("a control with a waiver or without its adapter can only be planned")
        groups[row["category"]].append(_claim(inputs, meta, row, document["ci"]))
    if not all(groups.values()) or len(
        {c.name.casefold() for group in groups.values() for c in group}
    ) != len(rows):
        raise ValueError("the claims need a standard, a practice and distinct names")
    return groups


def conformance_inputs(inputs: AddendumInputs) -> ConformanceInputs:
    """Return the conformance generator's inputs the addendum derives from its own.

    Parameters
    ----------
    inputs : AddendumInputs
        The commit, the scanner document and the declared committed files.

    Returns
    -------
    ConformanceInputs
        The metadata, the source README and the checked claim rows.

    Raises
    ------
    ValueError
        When the inputs hold a file the document does not declare, or the
        document, the files or the lock do not support the claims.
    """
    document = inputs.document
    declared = declared_paths(
        document,
        pylock="pylock.toml" in inputs.blobs,
        manifest=inputs.blobs.get("pyproject.toml", b""),
        cargo=inputs.blobs.get("Cargo.toml"),
    )
    if set(inputs.blobs) - declared:
        raise ValueError("the inputs hold a file the document does not declare")
    meta = _metadata(inputs)
    repo = _match(document["repository"], r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
    expected = _repository_project(inputs, meta["project"])
    if project_key(repo.split("/")[1]) != project_key(expected):
        raise ValueError("repository mismatch")
    lock = EffectiveProfileLock.from_dict(document["lock"])
    scan = document["scan"]
    if (
        scan["repository"] != repo
        or scan["revision"] != meta["revision"]
        or scan["lock_digest"] != lock.lock_digest
    ):
        raise ValueError("the scan belongs to another repository, commit or profile lock")
    receipts = document["receipts"]
    if not isinstance(receipts, list) or not receipts:
        raise ValueError("missing receipts")
    visibility = _match(document["visibility"], "public|private")
    if type(document["deployable_and_sellable"]) is not bool:
        raise ValueError("invalid stage")
    if type(document["rehearsal"]) is not bool:
        raise ValueError("the input does not say whether it is a rehearsal")
    own = _own_public_licences(inputs, meta, repo, visibility)
    meta.update(
        input_sha256=digest(encode(document)),
        repository=repo,
        visibility=visibility,
        date=date.fromisoformat(document["date"]).isoformat(),
        lock_digest=lock.lock_digest,
        receipts=sorted(require_digest(r, "receipt") for r in receipts),
        rehearsal=document["rehearsal"],
        regulatory="Pending determination."
        if document["deployable_and_sellable"]
        else "Not yet applicable.",
    )
    groups = _claim_groups(inputs, meta, lock)
    if own:
        refuse_open_source_claims(
            _blob(inputs, "README.md").decode(),
            (claim.topic for group in groups.values() for claim in group),
        )
    return ConformanceInputs(
        ConformanceMetadata.from_mapping(meta),
        _blob(inputs, "README.md"),
        tuple(groups["standard"]),
        tuple(groups["practice"]),
    )


def _require_new_folder(root: Path, output: Path) -> None:
    """Refuse a destination that exists or lies in the checkout."""
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(root.resolve()):
        raise ValueError("new external directory required")


def stage_files(root: Path, source: Path, output: Path) -> int:
    """Stage the six files; publish none on refusal and never overwrite a repository.

    Parameters
    ----------
    root : Path
        The checkout.
    source : Path
        The scanner export.
    output : Path
        The new folder, outside the checkout.

    Returns
    -------
    int
        0 when the files are staged, 2 when the input or the destination is refused.
    """
    try:
        _require_new_folder(root, output)
        files = generate(root, json.loads(source.read_bytes(), object_pairs_hook=_unique))
        with TemporaryDirectory(dir=output.parent) as stage:
            target = Path(stage) / "outputs"
            target.mkdir(mode=0o700)
            for name, data in files.items():
                (target / name).write_bytes(data)
            target.rename(output)
    except (
        ValueError,
        AttributeError,
        KeyError,
        TypeError,
        RecursionError,
        OSError,
        RuntimeError,
    ):
        print("the input or the destination is refused", file=sys.stderr)
        return 2
    print("Staged only. A trusted hybrid signature and release verification are required.")
    return 0


def add_stage_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the checkout, the scanner export and the new folder to a parser."""
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)


def main(argv: Sequence[str] | None = None) -> int:
    """Stage the files that the arguments name; ``rigor release-stage`` does the same."""
    parser = argparse.ArgumentParser(description=__doc__)
    add_stage_arguments(parser)
    args = parser.parse_args(argv)
    return stage_files(args.root, args.input, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
