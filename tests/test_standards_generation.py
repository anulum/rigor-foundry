# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — generated surfaces regenerated from their records over real repositories
"""Regenerate the conformance outputs a real repository commits, from their records.

Each test builds a repository whose source commit holds a README and whose audited
commit holds the six outputs the generator rendered from it, then changes one
thing: an output's bytes, a recorded input, the inventory or the record.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_support import (
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    registry_bytes,
)

from rigor_foundry.cli import main
from rigor_foundry.conformance import OUTPUTS, Claim, render
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_generation import (
    GENERATION_RECORD_SCHEMA,
    GENERATOR_MODULE,
    SURFACE_INVENTORY_SCHEMA,
    GenerationInputs,
    GenerationRecordError,
    evaluate_generated,
    generation_pins,
    generator_code_sha256,
    pair_records,
    parse_generation_record,
    parse_surface_inventory,
    resolve_generation,
)
from rigor_foundry.standards_surfaces import rigor_checkout_revision
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

LOGO = b'<p align="center">\n<a>\n<img src="protoscience_logo.png">\n'
README = b"# Demo\n\nA demonstration.\n\n" + LOGO
ROWS = [
    {
        "name": "One",
        "status": "certified",
        "evidence": "example.md",
        "topic": "one",
        "mapping": "",
        "detail": "",
    }
]


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _digest(data: bytes) -> str:
    """Return the SHA-256 of bytes."""
    return hashlib.sha256(data).hexdigest()


def _metadata(source: str) -> dict[str, Any]:
    """Return the 13 metadata values of a render from ``source``."""
    return {
        "annotations": {"2": "Apache-2.0", "10": "LicenseRef-Example"},
        "date": "2026-12-12",
        "files": {"README.md": _digest(README)},
        "input_sha256": "e" * 64,
        "license": "Apache-2.0",
        "lock_digest": "b" * 64,
        "project": "demo",
        "receipts": ["c" * 64],
        "regulatory": "Not yet applicable.",
        "repository": "anulum/demo",
        "revision": source,
        "version": "1.0.0",
        "visibility": "public",
    }


@dataclass
class Release:
    """A real repository with its rendered outputs, inventory and record documents."""

    repository: GitRepository
    tree: CommittedTree
    source: str
    outputs: dict[str, bytes]
    inventory: dict[str, Any]
    record: dict[str, Any]

    def inventory_bytes(self) -> bytes:
        """Return the inventory document's bytes."""
        return json.dumps(self.inventory).encode()

    def record_bytes(self) -> bytes:
        """Return the record document's bytes, bound to the current inventory."""
        record = copy.deepcopy(self.record)
        record["inventory_sha256"] = _digest(self.inventory_bytes())
        return json.dumps(record).encode()

    def judge(self, *records: bytes) -> tuple[dict[str, Any], list[str]]:
        """Return the generated part and its reason codes, after a JSON round trip."""
        inventory, parsed = resolve_generation(
            GenerationInputs(self.inventory_bytes(), None, records or (self.record_bytes(),), ())
        )
        part, reasons = evaluate_generated(
            self.tree, repository="demo", inventory=inventory, records=parsed
        )
        return json.loads(json.dumps(part)), [reason["code"] for reason in reasons]


def _build(tmp_path: Path, extra: dict[str, bytes] | None = None) -> Release:
    """Commit a README, then the outputs rendered from it, and describe both."""
    repository = GitRepository.create(tmp_path / "demo")
    (repository.root / ".gitignore").unlink()
    repository.write_bytes("README.md", README)
    source = repository.commit()
    outputs = render(_metadata(source), README, [Claim(**row) for row in ROWS], [])
    for path, data in {**outputs, **(extra or {})}.items():
        repository.write_bytes(path, data)
    repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    blob = repository.git_command("rev-parse", f"{source}:README.md").stdout.strip()
    inventory = {
        "schema_version": SURFACE_INVENTORY_SCHEMA,
        "repository": "demo",
        "commit_sha": tree.revision,
        "entries": [
            {"path": path, "kind": "tracked-generated", "sha256": _digest(data)}
            for path, data in sorted(outputs.items())
        ],
    }
    record = {
        "schema_version": GENERATION_RECORD_SCHEMA,
        "repository": "demo",
        "inventory_sha256": "0" * 64,
        "outputs": sorted(OUTPUTS),
        "source_revision": source,
        "generator": {
            "module": GENERATOR_MODULE,
            "version": "1.0.0",
            "code_sha256": generator_code_sha256(),
        },
        "inputs": {
            "metadata": _metadata(source),
            "readme": {"path": "README.md", "blob_id": blob},
            "standards": ROWS,
            "practices": [],
        },
    }
    return Release(repository, tree, source, outputs, inventory, record)


@pytest.fixture
def release(tmp_path: Path) -> Release:
    """Return a repository whose committed outputs regenerate exactly."""
    return _build(tmp_path)


def test_committed_outputs_regenerate_exactly_but_are_never_authorised(release: Release) -> None:
    """Replay and bind a correct record, and still refuse to accept its unverified authority."""
    part, codes = release.judge()
    [record] = part["records"]
    assert (record["replayed"], record["bound"], record["authorised"]) == (True, True, False)
    assert (record["generator"], record["owner"]) == (GENERATOR_MODULE, "unverified")
    assert (record["mismatches"], record["problems"]) == ([], [])
    assert all(not paths for paths in part["coverage"].values())
    assert codes == [
        "surfaces-inventory-unpinned",
        "surfaces-generation-records-unpinned",
        "surfaces-output-owner-unverified",
        "surfaces-output-authority-unverified",
    ]


def test_an_edited_body_under_a_correct_header_is_a_mismatch(tmp_path: Path) -> None:
    """Find a changed sentence in a committed output whose header and inventory still match."""
    built = _build(tmp_path)
    edited = built.outputs["COMPLIANCE.md"].replace(b"Compliance", b"Compliance (edited)", 1)
    built.repository.write_bytes("COMPLIANCE.md", edited)
    built.repository.commit()
    built.tree = read_committed_tree(_runner(), "demo", built.repository.root, RepoKind.FLAGSHIP)
    built.inventory["commit_sha"] = built.tree.revision
    for entry in built.inventory["entries"]:
        if entry["path"] == "COMPLIANCE.md":
            entry["sha256"] = _digest(edited)
    part, codes = built.judge()
    assert part["records"][0]["replayed"] is False
    assert part["records"][0]["mismatches"] == ["COMPLIANCE.md"]
    assert "surfaces-regeneration-mismatch" in codes
    assert part["coverage"]["mismatched"] == []


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"date": "2026-12-13"}, ["COMPLIANCE.md", "PRACTICES.md", "conformance.intoto.json"]),
        ({"input_sha256": "f" * 64}, ["conformance.intoto.json"]),
    ],
)
def test_drift_in_a_value_that_is_not_a_blob_is_a_mismatch(
    release: Release, change: dict[str, Any], expected: list[str]
) -> None:
    """Regenerate with a recorded date or input digest other than the one used."""
    release.record["inputs"]["metadata"].update(change)
    part, _codes = release.judge()
    assert part["records"][0]["mismatches"] == expected


def test_the_record_is_bound_to_its_source_and_subject(release: Release, tmp_path: Path) -> None:
    """Refuse a revision, repository, README path, blob id or digest that is not the source's."""
    cases: list[tuple[str, Any, str]] = [
        ("metadata.revision", "a" * 40, "the metadata revision is not the source revision"),
        ("metadata.repository", "anulum/other", "the metadata repository is not the audited"),
        ("repository", "other", "the record repository is not the audited repository"),
        ("readme.blob_id", "f" * 40, "the README blob id is not the one at the source revision"),
        ("metadata.files", {"README.md": "0" * 64}, "the README digest is not the one"),
    ]
    for field, value, message in cases:
        record = copy.deepcopy(release.record)
        target = record if "." not in field else record["inputs"][field.split(".")[0]]
        target[field.rsplit(".", 1)[-1]] = value
        record["inventory_sha256"] = _digest(release.inventory_bytes())
        part, _codes = release.judge(json.dumps(record).encode())
        problems = part["records"][0]["problems"]
        assert part["records"][0]["bound"] is False
        assert any(problem.startswith(message) for problem in problems), (field, problems)
        assert part["records"][0]["replayed"] is False
    record = copy.deepcopy(release.record)
    record["inputs"]["readme"]["path"] = "docs/README.md"
    record["inventory_sha256"] = _digest(release.inventory_bytes())
    part, _codes = release.judge(json.dumps(record).encode())
    assert part["records"][0]["problems"][-1] == "the readme input is not README.md"


def test_a_source_that_is_not_a_held_ancestor_binds_nothing(release: Release) -> None:
    """Refuse a source revision the audited commit does not descend from."""
    repository = release.repository
    repository.git_command("checkout", "-q", "--orphan", "side")
    repository.write_bytes("README.md", README)
    side = repository.commit()
    repository.git_command("checkout", "-q", "main")
    for source in (side, "d" * 40):
        record = copy.deepcopy(release.record)
        record["source_revision"] = source
        record["inputs"]["metadata"]["revision"] = source
        record["inventory_sha256"] = _digest(release.inventory_bytes())
        part, _codes = release.judge(json.dumps(record).encode())
        problems = part["records"][0]["problems"]
        assert "the source revision is not a held ancestor of the audited commit" in problems
        assert "README.md is not a regular file at the source revision" in problems or (
            source == side
        )


def test_a_readme_that_is_a_link_at_the_source_is_not_a_regular_input(tmp_path: Path) -> None:
    """Refuse a README the source revision holds as a symbolic link."""
    repository = GitRepository.create(tmp_path / "demo")
    (repository.root / ".gitignore").unlink()
    repository.write_bytes("README.real", README)
    repository.symlink("README.md", "README.real")
    source = repository.commit()
    repository.write_bytes("COMPLIANCE.md", b"x\n")
    repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    built = Release(repository, tree, source, {}, {}, {})
    built.inventory = {
        "schema_version": SURFACE_INVENTORY_SCHEMA,
        "repository": "demo",
        "commit_sha": tree.revision,
        "entries": [{"path": "COMPLIANCE.md", "kind": "tracked-generated", "sha256": "0" * 64}],
    }
    built.record = _build(tmp_path / "other").record
    built.record["source_revision"] = source
    built.record["inputs"]["metadata"]["revision"] = source
    part, _codes = built.judge()
    assert (
        "README.md is not a regular file at the source revision" in part["records"][0]["problems"]
    )


def test_another_generator_is_never_replayed(release: Release) -> None:
    """Refuse to compare a record whose generator code is not this RIGOR's module."""
    release.record["generator"]["code_sha256"] = "0" * 64
    part, _codes = release.judge()
    assert part["records"][0]["replayed"] is False
    assert (
        "the record's generator is not this RIGOR's conformance module"
        in (part["records"][0]["problems"])
    )


def test_readme_requires_the_source_repository_object_format(
    release: Release, tmp_path: Path
) -> None:
    """Equal README bytes from another Git object format cannot identify the source blob."""
    other = GitRepository.create(tmp_path / "other", object_format="sha256")
    other.write_bytes("README.md", README)
    other.commit()
    alternate = other.git_command("rev-parse", "HEAD:README.md").stdout.strip()
    record = json.loads(release.record_bytes())
    assert len(alternate) == 64 and len(record["inputs"]["readme"]["blob_id"]) == 40
    record["inputs"]["readme"]["blob_id"] = alternate
    part, _ = release.judge(json.dumps(record).encode())
    result = part["records"][0]
    assert not result["bound"] and not result["replayed"]
    assert "the README blob id is not the one at the source revision" in result["problems"]


def test_a_record_of_another_inventory_is_reported(release: Release) -> None:
    """Report a record bound to another inventory than the one supplied."""
    record = copy.deepcopy(release.record)
    record["inventory_sha256"] = "1" * 64
    part, codes = release.judge(json.dumps(record).encode())
    assert part["records"][0]["problems"] == ["the record names another inventory"]
    assert not part["records"][0]["bound"] and not part["records"][0]["replayed"]
    assert len(part["coverage"]["missing_record"]) == len(OUTPUTS)
    mixed, _ = release.judge(release.record_bytes(), json.dumps(record).encode())
    assert not mixed["coverage"]["duplicate_producer"]
    assert not mixed["coverage"]["missing_record"]
    assert "surfaces-regeneration-mismatch" in codes


def test_a_record_that_fails_any_binding_check_produces_no_output(release: Release) -> None:
    """A record unbound by its README, not only by its inventory, counts as no producer."""
    record = json.loads(release.record_bytes())
    record["inputs"]["readme"]["blob_id"] = "0" * 40
    alone, codes = release.judge(json.dumps(record).encode())
    assert not alone["records"][0]["bound"] and not alone["records"][0]["replayed"]
    assert (
        "the README blob id is not the one at the source revision"
        in (alone["records"][0]["problems"])
    )
    assert len(alone["coverage"]["missing_record"]) == len(OUTPUTS)
    assert "surfaces-output-record-missing" in codes
    mixed, _ = release.judge(release.record_bytes(), json.dumps(record).encode())
    assert not mixed["coverage"]["duplicate_producer"]
    assert not mixed["coverage"]["missing_record"]


def test_a_generator_version_label_changes_no_judgement(release: Release) -> None:
    """The generator version is descriptive: another label leaves every judgement as it was."""
    record = json.loads(release.record_bytes())
    record["generator"]["version"] = "9999.0.0"
    relabelled, relabelled_codes = release.judge(json.dumps(record).encode())
    original, codes = release.judge(release.record_bytes())
    assert [
        {k: v for k, v in item.items() if k != "sha256"} for item in relabelled["records"]
    ] == [{k: v for k, v in item.items() if k != "sha256"} for item in original["records"]]
    assert relabelled["records"][0]["sha256"] != original["records"][0]["sha256"]
    assert relabelled["coverage"] == original["coverage"]
    assert relabelled_codes == codes


def test_recorded_inputs_the_generator_refuses_are_never_replayed(tmp_path: Path) -> None:
    """Report a bound source README the generator cannot render, as the generator refuses it."""
    built = _build(tmp_path)
    plain = b"# Demo without a brand block\n"
    built.repository.write_bytes("README.md", plain)
    source = built.repository.commit()
    built.tree = read_committed_tree(_runner(), "demo", built.repository.root, RepoKind.FLAGSHIP)
    built.inventory["commit_sha"] = built.tree.revision
    blob = built.repository.git_command("rev-parse", f"{source}:README.md").stdout.strip()
    built.record["source_revision"] = source
    built.record["inputs"]["metadata"].update(revision=source, files={"README.md": _digest(plain)})
    built.record["inputs"]["readme"]["blob_id"] = blob
    part, _codes = built.judge()
    [record] = part["records"]
    assert (record["bound"], record["replayed"]) == (True, False)
    assert record["mismatches"][0].startswith("the generator refuses the recorded inputs")


def test_an_inventory_without_records_has_every_output_unproduced(release: Release) -> None:
    """Report each tracked generated entry without a record, and no record reason."""
    inventory, records = resolve_generation(
        GenerationInputs(release.inventory_bytes(), None, (), ())
    )
    assert records == []
    part, reasons = evaluate_generated(
        release.tree, repository="demo", inventory=inventory, records=records
    )
    codes = [reason["code"] for reason in reasons]
    assert codes == ["surfaces-inventory-unpinned", "surfaces-output-record-missing"]
    coverage = json.loads(json.dumps(part))["coverage"]
    assert len(coverage["missing_record"]) == len(OUTPUTS)


def test_coverage_is_exact_and_found_without_headers(tmp_path: Path) -> None:
    """Find missing, duplicated, extra, misclassified and unlisted outputs, with or without headers."""
    header = (
        "Generated by RIGOR-FOUNDRY from commit `"
        + "a" * 40
        + "` and EffectiveProfileLock `"
        + "b" * 64
        + "`.\n"
    )
    built = _build(
        tmp_path,
        {"docs/old.md": header.encode(), "docs/crlf.md": header.replace("\n", "\r\n").encode()},
    )
    copy_path = "docs/copy.json"
    built.repository.write_bytes(copy_path, built.outputs["discoverability.json"])
    built.repository.commit()
    built.tree = read_committed_tree(_runner(), "demo", built.repository.root, RepoKind.FLAGSHIP)
    built.inventory["commit_sha"] = built.tree.revision
    entries = [entry for entry in built.inventory["entries"] if entry["path"] != "software.jsonld"]
    for entry in entries:
        if entry["path"] == "PRACTICES.md":
            entry["kind"] = "external-page"
    entries.append({"path": "gone.md", "kind": "tracked-generated", "sha256": "0" * 64})
    entries.append({"path": "README.md.bak", "kind": "tracked-generated", "sha256": "0" * 64})
    built.inventory["entries"] = entries
    first = built.record_bytes()
    # A second bound record (a descriptive version label differs) produces every output again.
    second_record = json.loads(first)
    second_record["generator"]["version"] = "9999.0.0"
    part, codes = built.judge(first, json.dumps(second_record).encode())
    coverage = part["coverage"]
    assert coverage["missing"] == [{"path": "gone.md"}, {"path": "README.md.bak"}]
    assert coverage["missing_record"] == [{"path": "gone.md"}, {"path": "README.md.bak"}]
    assert {"path": "COMPLIANCE.md"} in coverage["duplicate_producer"]
    assert coverage["extra_output"] == [{"path": "software.jsonld"}] * 2
    assert coverage["wrong_kind"] == [{"path": "PRACTICES.md"}] * 2
    assert coverage["unassessed"] == [{"path": "PRACTICES.md"}]
    assert coverage["unlisted"] == [
        {"path": "docs/copy.json"},
        {"path": "docs/crlf.md"},
        {"path": "docs/old.md"},
        {"path": "software.jsonld"},
    ]
    assert part["records"][1]["bound"] is True
    for code in (
        "surfaces-output-missing",
        "surfaces-output-record-missing",
        "surfaces-output-duplicate-producer",
        "surfaces-output-extra",
        "surfaces-output-wrong-kind",
        "surfaces-output-unlisted",
        "surfaces-output-unassessed",
    ):
        assert code in codes


def test_a_tracked_output_whose_digest_differs_from_the_inventory(release: Release) -> None:
    """Report an inventoried output whose committed bytes have another digest."""
    release.inventory["entries"][0]["sha256"] = "0" * 64
    part, codes = release.judge()
    assert part["coverage"]["mismatched"] == [{"path": release.inventory["entries"][0]["path"]}]
    assert "surfaces-output-digest-mismatch" in codes


def test_without_an_inventory_or_for_another_subject_nothing_is_checked(release: Release) -> None:
    """Report an absent inventory, and one for another repository or commit."""
    part, reasons = evaluate_generated(release.tree, repository="demo", inventory=None, records=[])
    assert (part, [reason["code"] for reason in reasons]) == (
        {"inventory": None, "records": [], "coverage": {}},
        ["surfaces-inventory-absent"],
    )
    for change in ({"repository": "other"}, {"commit_sha": "0" * 40}):
        release.inventory.update(change)
        part, codes = release.judge()
        assert part["records"] == [] and codes[-1] == "surfaces-inventory-other-subject"


def test_pins_pair_one_to_one_by_digest() -> None:
    """Pair each pin with exactly one record, and refuse orphans, repeats and identical records."""
    one, two = b'{"a":1}', b'{"a":2}'
    assert pair_records([one, two], [_digest(two)]) == ((one, False), (two, True))
    for records, pins, message in (
        ([one, one], [], "same bytes"),
        ([one], [_digest(one), _digest(one)], "given twice"),
        ([one], [_digest(two)], "name no supplied record"),
    ):
        with pytest.raises(GenerationRecordError, match=message):
            pair_records(records, pins)


def test_given_pins_are_foreign_until_rigor_pins_them(release: Release) -> None:
    """List every given pin against RIGOR's own, and refuse an inventory without its given pin."""
    assert generation_pins(None) == []
    assert generation_pins(GenerationInputs(None, None, (), ("3" * 64,))) == [
        ("a generation record", "3" * 64, None)
    ]
    record = release.record_bytes()
    assert resolve_generation(GenerationInputs(None, None, (record,), ()))[0] is None
    inputs = GenerationInputs(release.inventory_bytes(), "1" * 64, (), ("2" * 64,))
    assert generation_pins(inputs) == [
        ("the surface inventory", "1" * 64, None),
        ("a generation record", "2" * 64, None),
    ]
    assert resolve_generation(None) == (None, [])
    with pytest.raises(GenerationRecordError, match="given pin"):
        resolve_generation(inputs)


def _inventory_with(change: dict[str, Any]) -> bytes:
    """Return an inventory document with one change."""
    document: dict[str, Any] = {
        "schema_version": SURFACE_INVENTORY_SCHEMA,
        "repository": "demo",
        "commit_sha": "a" * 40,
        "entries": [{"path": "a.md", "kind": "tracked-generated", "sha256": "0" * 64}],
    }
    document.update(change)
    return json.dumps(document).encode()


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{", "surface inventory"),
        (b'{"a":1,"a":2}', "repeats"),
        (_inventory_with({"extra": 1}), "exactly"),
        (_inventory_with({"schema_version": "x"}), "schema must be"),
        (_inventory_with({"entries": []}), "non-empty list"),
        (_inventory_with({"entries": [{"path": "a"}]}), "a path, a kind and a sha256"),
        (
            _inventory_with(
                {
                    "entries": [
                        {
                            "path": "a",
                            "path_bytes": "61",
                            "kind": "tracked-generated",
                            "sha256": "0" * 64,
                        }
                    ]
                }
            ),
            "exactly one of path",
        ),
        (
            _inventory_with({"entries": [{"path": "a", "kind": "other", "sha256": "0" * 64}]}),
            "is not one of",
        ),
        (
            _inventory_with(
                {"entries": [{"path_bytes": "6", "kind": "tracked-generated", "sha256": "0" * 64}]}
            ),
            "path_bytes is malformed",
        ),
        (
            _inventory_with(
                {"entries": [{"path": "a", "kind": "tracked-generated", "sha256": "z"}]}
            ),
            "sha256 is malformed",
        ),
        (
            _inventory_with(
                {"entries": [{"path": "a", "kind": "external-page", "sha256": "0" * 64}] * 2}
            ),
            "one path twice",
        ),
        (_inventory_with({"commit_sha": "x"}), "commit is malformed"),
    ],
)
def test_a_malformed_inventory_is_refused(data: bytes, message: str) -> None:
    """Refuse every malformed inventory."""
    with pytest.raises(GenerationRecordError, match=message):
        parse_surface_inventory(data)


def test_an_inventory_path_given_as_bytes_names_the_exact_path() -> None:
    """Read a path that is not UTF-8 from the hexadecimal of its bytes."""
    data = _inventory_with(
        {"entries": [{"path_bytes": "61ff", "kind": "tracked-generated", "sha256": "0" * 64}]}
    )
    assert parse_surface_inventory(data).entries[0].path == "a\udcff"


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ((), b"{", "generation record"),
        (("extra",), 1, "exactly"),
        (("schema_version",), "x", "schema must be"),
        (("outputs",), ["README.md"], "outputs must be exactly"),
        (("outputs",), "README.md", "outputs must be exactly"),
        (("generator", "extra"), 1, "generator must be"),
        (("inputs", "extra"), 1, "inputs must be"),
        (("inputs", "readme", "extra"), 1, "readme input must be"),
        (("inputs", "metadata"), [], "metadata input must be an object"),
        (("inputs", "metadata", "extra"), 1, "conformance metadata keys"),
        (("inputs", "standards"), {}, "standards input must be a list"),
        (("inputs", "standards", 0, "extra"), 1, "standards input must be"),
        (("inputs", "practices"), [dict(ROWS[0], name=1)], "practices input fields"),
        (("inventory_sha256",), "x", "inventory digest is malformed"),
        (("source_revision",), "x", "source revision is malformed"),
        (("inputs", "readme", "blob_id"), "x", "blob id is malformed"),
    ],
)
def test_a_malformed_record_is_refused(
    release: Release, path: tuple[Any, ...], value: Any, message: str
) -> None:
    """Refuse every malformed record member, at any depth, a partial output list included."""
    if path == ():
        data = value
    else:
        record = copy.deepcopy(release.record)
        target = record
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        data = json.dumps(record).encode()
    with pytest.raises(GenerationRecordError, match=message):
        parse_generation_record(data)


def test_the_rigor_checkout_is_named_only_when_clean(tmp_path: Path) -> None:
    """Name the commit of a clean checkout, and refuse a dirty one, an empty one and no checkout."""
    repository = GitRepository.create(tmp_path / "rigor")
    assert rigor_checkout_revision(repository.root, _runner())[0] is None
    repository.write_bytes("a.py", b"x = 1\n")
    head = repository.commit()
    assert rigor_checkout_revision(repository.root, _runner()) == (head, "")
    repository.write_bytes("b.py", b"y = 1\n")
    assert rigor_checkout_revision(repository.root, _runner())[0] is None
    (repository.root / "b.py").unlink()
    repository.write_bytes("a.py", b"x = 2\n")
    commit, reason = rigor_checkout_revision(repository.root, _runner())
    assert (commit, reason) == (None, "RIGOR's checkout has no commit or has uncommitted changes")
    assert rigor_checkout_revision(tmp_path, _runner()) == (
        None,
        "RIGOR is not running from a Git checkout",
    )


def _command(tmp_path: Path, release: Release, *extra: str) -> list[str]:
    """Return a standards-audit command over the test registry for the release's tree."""
    files = {
        "standards.json": registry_bytes(),
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
        "inventory.json": release.inventory_bytes(),
        "record.json": release.record_bytes(),
    }
    for name, content in files.items():
        (tmp_path / name).write_bytes(content)
    return [
        "standards-audit",
        "--profile",
        str(tmp_path / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(release.tree.path),
        "--name",
        "demo",
        "--registry",
        str(tmp_path / "standards.json"),
        "--registry-sha256",
        _digest(registry_bytes()),
        "--pack",
        str(tmp_path / "core.json"),
        "--pack",
        str(tmp_path / "domain.json"),
        *extra,
    ]


def test_the_command_replays_a_supplied_record_in_a_dry_run(
    tmp_path: Path, release: Release
) -> None:
    """Carry the inventory and the record, with its pin, from the command into the block."""
    out = tmp_path / "result.json"
    command = _command(
        tmp_path,
        release,
        "--surface-inventory",
        str(tmp_path / "inventory.json"),
        "--generation-record",
        str(tmp_path / "record.json"),
        "--generation-record-sha256",
        _digest(release.record_bytes()),
        "--dry-run",
        "--out",
        str(out),
    )
    assert main(command) == 0
    generated = json.loads(out.read_text(encoding="utf-8"))["surfaces"]["generated"]
    assert generated["inventory"] == _digest(release.inventory_bytes())
    assert generated["records"][0]["replayed"] is True


def test_the_command_refuses_unpaired_or_undeclared_pins(
    tmp_path: Path, release: Release, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a pin without its document, an orphan record pin, and any pin outside a dry run."""
    record = str(tmp_path / "record.json")
    cases = [
        (("--surface-inventory-sha256", "0" * 64, "--dry-run"), "names no --surface-inventory"),
        (
            ("--generation-record", record, "--generation-record-sha256", "0" * 64, "--dry-run"),
            "name no supplied record",
        ),
        (
            (
                "--generation-record",
                record,
                "--generation-record-sha256",
                _digest(release.record_bytes()),
            ),
            "admitted only in a dry run",
        ),
    ]
    for extra, message in cases:
        assert main(_command(tmp_path, release, *extra)) == 2
        assert message in capsys.readouterr().err
