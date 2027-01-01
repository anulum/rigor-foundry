# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release evidence tests
"""Exercise statement and surface agreement independently of signing infrastructure."""

import ast
import hashlib
import json
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from syrupy.assertion import SnapshotAssertion

from rigor_foundry.addendum_g import collect_addendum_inputs
from rigor_foundry.conformance import (
    METADATA_KEYS,
    OUTPUTS,
    REHEARSAL_NOTICE,
    STATEMENT,
    Claim,
    ConformanceInputs,
    ConformanceMetadata,
    check_statement,
    render,
    render_inputs,
    verify_release,
)
from rigor_foundry.tier0_rules_p import readme_end_order

LOGO = b'<p align="center">\r\n<a>\r\n<img src="protoscience_logo.png">\r\n'
# The nine keys this generator was first tested with; the declaration now has 14.
OLD_META: dict[str, Any] = {
    "repository": "example/example",
    "version": "1.0.0",
    "date": "2026-12-12",
    "revision": "a" * 40,
    "lock_digest": "b" * 64,
    "receipts": ["c" * 64],
    "license": "LicenseRef-Example",
    "annotations": {"1": "LicenseRef-Example"},
    "regulatory": "Pending determination.",
}
META: dict[str, Any] = OLD_META | {
    "project": "example",
    "files": {"README.md": "d" * 64},
    "input_sha256": "e" * 64,
    "rehearsal": False,
    "targets": {"OpenSSF Scorecard 10": "open", "SLSA level 3": "not applicable yet"},
    "visibility": "private",
}
ROWS = [
    Claim(name, status, "" if status == "planned" else "example.md", name.lower())
    for name, status in (
        ("One", "certified"),
        ("Two", "aligned"),
        ("Three", "implements"),
        ("Four", "planned"),
    )
]
PRACTICES = [Claim("Five", "enforced in CI", "ci.md", "five", "OSPS-BR-01")]
# Output digests for lines 2 and 10. Four are those of the generator before its inputs were
# typed. The statement has since gained the word about rehearsal, and in it and in
# COMPLIANCE.md the planned row has lost its proof and the targets are named.
PINNED = {
    "COMPLIANCE.md": "649c7ca30c8cb23e398d4ff4ebf6318381585c985ccf5d88e67b7ea6dafb9fb9",
    "PRACTICES.md": "b3b0a41845acb47ae96848eb8d5e82064be37629348e564a6217235dde1f5e3d",
    "README.md": "fd62673085cbaff41bcf25aae0aa1ff28f1aa0f096aaa2599e2c8980a865a0ed",
    STATEMENT: "ff7cd94be539bae34b007fd5c8a972530b1e314c8e060ab93ca91298d446eca7",
    "discoverability.json": "13316d366c0174bcccdf067979048511706ab0958c1784a290397942a3ad4183",
    "software.jsonld": "7513de99f393ba6211eb35ed34bfdda0f215aa9757abb22c622d8558ea6790dc",
}


def reject_unsigned(envelope: bytes) -> tuple[str, bytes]:
    """Refuse all envelopes without a trust root."""
    raise PermissionError("no trust root")


def test_consistency() -> None:
    """Any byte change or missing attestation must block the release."""
    rows = [
        Claim(name, status, "" if status == "planned" else "example.md", name.lower())
        for name, status in (
            ("One", "certified"),
            ("Two", "aligned"),
            ("Three", "implements"),
            ("Four", "planned"),
        )
    ]
    files = render(META, LOGO, rows, [])
    assert render(META, files["README.md"], rows, []) == files
    assert b"Four" not in files["README.md"]
    assert b"AGPL" not in files["COMPLIANCE.md"]
    assert json.loads(files["software.jsonld"])["dct:conformsTo"] == ["One"]
    for name, data in files.items():
        with pytest.raises(ValueError, match="a release file is missing or differs"):
            verify_release(
                files, {**files, name: data + b" "}, b"unsigned", verify_hybrid=reject_unsigned
            )
    with pytest.raises(ValueError):
        verify_release(files, files, b"", verify_hybrid=reject_unsigned)
    with pytest.raises(PermissionError):
        verify_release(files, files, b"unsigned", verify_hybrid=reject_unsigned)
    payload = files[STATEMENT]
    media = "application/vnd.in-toto+json"
    check_statement(payload, media, payload)
    with pytest.raises(ValueError):
        check_statement(payload, media, payload + b" ")
    with pytest.raises(ValueError):
        check_statement(payload, "text/plain", payload)


def test_only_a_planned_claim_has_no_proof() -> None:
    """A planned row shows its stage alone, and no other row can go without evidence."""
    files = render(META, LOGO, ROWS, PRACTICES)
    row = '<a id="standard-4"></a>Four | planned  | — | — |'
    assert row in files["COMPLIANCE.md"].decode()
    for status, evidence in (("planned", "example.md"), ("aligned", ""), ("measured", "")):
        wrong = [Claim("Six", status, evidence, "six")]
        for standards, practices in ((wrong, PRACTICES), (ROWS, wrong)):
            with pytest.raises(ValueError, match=r"^every claim needs evidence, except a planned"):
                render(META, LOGO, standards, practices)


def test_every_file_of_a_rehearsal_says_so_and_none_can_be_released() -> None:
    """A copy of any one output says what it is, and the set is refused before its signature."""
    real = render(META, LOGO, ROWS, PRACTICES)
    rehearsed = render(META | {"rehearsal": True}, LOGO, ROWS, PRACTICES)
    assert set(rehearsed) == set(OUTPUTS)
    assert not any(b"ehears" in data for name, data in real.items() if name != STATEMENT)
    for name in ("README.md", "COMPLIANCE.md", "PRACTICES.md"):
        text = rehearsed[name].decode()
        assert text.count(f"> **{REHEARSAL_NOTICE}**") == 1
        assert text.index(REHEARSAL_NOTICE) < text.index(
            "One" if name != "PRACTICES.md" else "Five"
        )
    assert json.loads(rehearsed["discoverability.json"])["rehearsal"] == REHEARSAL_NOTICE
    assert json.loads(rehearsed["software.jsonld"])["creativeWorkStatus"] == REHEARSAL_NOTICE
    assert json.loads(rehearsed[STATEMENT])["predicate"]["rehearsal"] is True
    again = render(META | {"rehearsal": True}, rehearsed["README.md"], ROWS, PRACTICES)
    assert again == rehearsed
    assert render(META, rehearsed["README.md"], ROWS, PRACTICES) == real
    with pytest.raises(ValueError, match="a rehearsal cannot be released"):
        verify_release(rehearsed, rehearsed, b"signed", verify_hybrid=reject_unsigned)
    with pytest.raises(PermissionError, match="no trust root"):
        verify_release(real, real, b"signed", verify_hybrid=reject_unsigned)


@pytest.mark.parametrize(
    "original", [b"", LOGO + LOGO, b"## Standards\nManual\n" + LOGO, LOGO + b"## Standards\n"]
)
def test_brand_preservation(original: bytes) -> None:
    """Do not guess at ambiguous placement or remove manual prose."""
    with pytest.raises(ValueError):
        render(META, original, [], [])


BRAND = (
    b"<!-- logo-block:start -->\n![A](a.jpg)\n\n![B](b.svg)\n<!-- logo-block:end -->\n\n"
    b"## Text and data mining reservation\n\nReserved.\n"
)


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_committed_brand_boundaries(tmp_path: Path, newline: bytes) -> None:
    """Render the committed block with its reservation intact and verify the P10 order."""
    repo = GitRepository.create(tmp_path / "brand")
    prefix = b"## Licence" + newline * 2
    tail = BRAND.replace(b"\n", newline)
    repo.write_bytes("README.md", prefix + tail)
    revision = repo.commit()
    repo.write_bytes("README.md", b"uncommitted")
    inputs = collect_addendum_inputs(repo.root, {}, revision=revision)
    source = inputs.blobs["README.md"]
    assert source == prefix + tail
    metadata = META | {
        "revision": revision,
        "files": {"README.md": hashlib.sha256(source).hexdigest()},
        "visibility": "public",
        "license": "MPL-2.0",
        "annotations": {"1": "MPL-2.0"},
    }
    files = render(metadata, source, ROWS, PRACTICES)
    readme = files["README.md"]
    assert readme.startswith(prefix + b"<!-- standards:start -->" + newline)
    assert readme.endswith(b"<!-- standards:end -->" + newline * 2 + tail)
    assert readme_end_order(readme.decode())
    assert render(metadata, readme, ROWS, PRACTICES) == files
    assert render(metadata, readme, [], []) == render(metadata, source, [], [])


def test_marker_wrapped_html_preserves_the_public_licence_notice() -> None:
    """Keep an existing HTML brand inside the markers and replace only the generated text."""
    source = BRAND.replace(b"![A](a.jpg)\n\n![B](b.svg)", LOGO)
    metadata = META | {"visibility": "public"}
    readme = render(metadata, source, ROWS, PRACTICES)["README.md"]
    assert readme.endswith(source)
    assert readme_end_order(readme.decode())
    assert readme.count(b"[LicenseRef-Example](LICENSES/LicenseRef-Example.txt)") == 1
    assert render(metadata, readme, ROWS, PRACTICES)["README.md"] == readme


BY_HAND = (
    b"# Demo\n\nWritten by hand.\n\n<!-- standards:start -->\n"
    b"<!-- tier0v2:hand-written pending-regeneration -->\n## Standards\n\n"
    b"**Practices:** typed.\n<!-- standards:end -->\n\n"
)
"""The first part of the README of a foundation repository, before its logos."""
LOGOS = (
    b'<p align="center">\n  <a href="https://www.anulum.li">\n'
    b'    <img src="docs/assets/protoscience_logo.png" height="44" alt="PROTOSCIENCE">\n'
    b"  </a>\n</p>\n"
)


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
@pytest.mark.parametrize("marked", [False, True], ids=["logos without comments", "with comments"])
def test_the_section_that_waits_for_the_generator_is_replaced(
    newline: bytes, marked: bool
) -> None:
    """Nobody prepares the README of a foundation repository, and its other text stays.

    Parameters
    ----------
    newline : bytes
        The end of each line.
    marked : bool
        Whether somebody put the comments around the logos before.
    """
    block = b"<!-- logo-block:start -->\n" + LOGOS + b"<!-- logo-block:end -->\n"
    end = b"\n## Text and data mining reservation\n\nReserved.\n"
    source = (BY_HAND + (block if marked else LOGOS) + end).replace(b"\n", newline)
    readme = render(META, source, ROWS, PRACTICES)["README.md"]
    assert readme.startswith(
        b"# Demo\n\nWritten by hand.\n\n<!-- standards:start -->\n## Standards\n".replace(
            b"\n", newline
        )
    )
    assert readme.endswith(newline * 2 + (block + end).replace(b"\n", newline))
    assert b"hand-written" not in readme and b"**Practices:** typed." not in readme
    assert readme_end_order(readme.decode())
    assert render(META, readme, ROWS, PRACTICES)["README.md"] == readme


@pytest.mark.parametrize(
    ("original", "reason"),
    [
        (BY_HAND + b"Manual.\n" + LOGOS, "ambiguous README markers"),
        (BY_HAND + b'<p align="center">\nA\nB\n</p>\n', "ambiguous README markers"),
        (BY_HAND + BY_HAND + LOGOS, "ambiguous README markers"),
        (BY_HAND.replace(b"## Standards", b"Manual.\n## Standards") + LOGOS, "ambiguous README"),
    ],
    ids=["text before the logos", "another block", "two sections", "text before the heading"],
)
def test_another_form_of_the_first_section_is_refused(original: bytes, reason: str) -> None:
    """Only the exact form of a foundation repository is taken over without a person."""
    with pytest.raises(ValueError, match=f"^{reason}"):
        render(META, original, ROWS, PRACTICES)


@pytest.mark.parametrize(
    ("original", "reason"),
    [
        (BRAND + BRAND, "ambiguous README markers"),
        (BRAND.replace(b"logo-block:end", b"logo-block:start"), "ambiguous README markers"),
        (BRAND.replace(b"<!-- logo-block:start -->", b""), "ambiguous README markers"),
        (BRAND.replace(b"![A](a.jpg)\n\n![B](b.svg)", b""), "empty logo block"),
        (LOGO + BRAND, "brand outside the declared logo block"),
        (b"<!-- begin generated standards -->\n" + BRAND, "ambiguous README markers"),
        (b"<!-- standards:start -->\n" + BRAND, "ambiguous README markers"),
        (b"## Standards\nManual.\n" + BRAND, "ambiguous standards markers"),
        (
            b"<!-- standards:start -->\n## Standards\n<!-- standards:end -->\nManual.\n" + BRAND,
            "non-generated material before logo",
        ),
    ],
)
def test_refuse_ambiguous_brand_markers(original: bytes, reason: str) -> None:
    """Never erase manual material or choose between conflicting insertion points."""
    with pytest.raises(ValueError, match=f"^{reason}$"):
        render(META, original, ROWS, PRACTICES)


def test_topic_limit() -> None:
    """Require editorial resolution instead of silent truncation."""
    with pytest.raises(ValueError, match="topics"):
        render(
            META, LOGO, [], [Claim(str(i), "enforced in CI", "checks", str(i)) for i in range(21)]
        )


def test_manual_content() -> None:
    """Preserve handwritten material between generated content and the brand."""
    original = render(META, LOGO, [], [])["README.md"]
    for marker in (b"## Standards", LOGO):
        with pytest.raises(ValueError):
            render(META, original.replace(marker, b"Manual text\n" + marker), [], [])


@pytest.mark.parametrize(
    "annotations",
    [
        {"2": "LicenseRef-Example", "10": "Apache-2.0"},
        {"10": "Apache-2.0", "2": "LicenseRef-Example"},
    ],
)
def test_annotation_lines_keep_numeric_order_through_a_sorted_round_trip(
    annotations: dict[str, str],
) -> None:
    """Render the bytes the generator gave before its inputs were typed, in either key order."""
    metadata = json.loads(json.dumps(META | {"annotations": annotations}, sort_keys=True))
    outputs = render(metadata, LOGO, ROWS, PRACTICES)
    assert sorted(outputs) == sorted(OUTPUTS)
    assert {name: hashlib.sha256(data).hexdigest() for name, data in outputs.items()} == PINNED


def test_the_published_files_are_the_approved_ones(snapshot: SnapshotAssertion) -> None:
    """Show which line of which published file changed; a digest only tells that one did."""
    files = render(META, LOGO.replace(b"\r\n", b"\n"), ROWS, PRACTICES)
    readable = {
        name: data.decode("utf-8").split("\n") if name.endswith(".md") else json.loads(data)
        for name, data in files.items()
    }
    assert readable == snapshot


def test_the_typed_declaration_is_what_render_reads() -> None:
    """Give the same bytes through the typed inputs and through the mapping."""
    inputs = ConformanceInputs(
        ConformanceMetadata.from_mapping(META), LOGO, tuple(ROWS), tuple(PRACTICES)
    )
    assert render_inputs(inputs) == render(META, LOGO, ROWS, PRACTICES)
    assert set(inputs.metadata.to_mapping()) == set(METADATA_KEYS) == set(META)


def test_the_nine_key_metadata_is_refused_rather_than_completed() -> None:
    """Refuse the old metadata explicitly; a missing input is never defaulted."""
    with pytest.raises(ValueError, match=r"missing \['files', 'input_sha256', 'project'"):
        render(OLD_META, LOGO, ROWS, PRACTICES)


def test_the_targets_are_named_apart_from_the_claims() -> None:
    """The document lists them after the table, and one without targets has no such section."""
    text = render(META, LOGO, ROWS, PRACTICES)["COMPLIANCE.md"].decode()
    section = text.split("\n## Targets\n")[1].split("\n## ")[0]
    assert section.endswith(
        "None of them is stated as reached.\n\n"
        "- OpenSSF Scorecard 10: open\n- SLSA level 3: not applicable yet\n"
    )
    without = render(META | {"targets": {}}, LOGO, ROWS, PRACTICES)["COMPLIANCE.md"].decode()
    assert without == text.replace(f"\n## Targets\n{section}", "")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"extra": 1}, r"extra \['extra'\]"),
        ({"annotations": {"02": "X"}}, "canonical decimals"),
        ({"annotations": {"0": "X"}}, "canonical decimals"),
        ({"annotations": {"x": "X"}}, "canonical decimals"),
        ({"annotations": ["1"]}, "map strings to strings"),
        ({"annotations": {"1": 1}}, "map strings to strings"),
        ({"files": {"README.md": "short"}}, "SHA-256 digests"),
        ({"receipts": "c" * 64}, "must be a list"),
        ({"receipts": 5}, "must be a list"),
        ({"receipts": ["short"]}, "receipts is malformed"),
        ({"date": "20261212"}, "calendar date"),
        ({"date": ""}, "date is malformed"),
        ({"visibility": "internal"}, "visibility is malformed"),
        ({"revision": "a" * 39}, "revision is malformed"),
        ({"input_sha256": "e"}, "input_sha256 is malformed"),
        ({"lock_digest": None}, "lock_digest is malformed"),
        ({"project": ""}, "project is malformed"),
        ({"rehearsal": "no"}, "rehearsal must be true or false"),
        ({"rehearsal": 0}, "rehearsal must be true or false"),
        ({"targets": ["SLSA level 3"]}, "targets must map strings to strings"),
        ({"targets": {"SLSA level 3": "reached"}}, "targets must be open or not applicable yet"),
        ({"targets": {"": "open"}}, "targets must be open or not applicable yet"),
    ],
)
def test_every_malformed_metadata_value_is_refused(change: dict[str, Any], message: str) -> None:
    """Refuse an extra key, a non-canonical line and every malformed value."""
    with pytest.raises(ValueError, match=message):
        ConformanceMetadata.from_mapping(META | change)


def test_the_generator_imports_nothing_of_rigor_foundry() -> None:
    """Keep the module's own bytes the whole generator, so its digest identifies it."""
    source = resources.files("rigor_foundry").joinpath("conformance.py").read_text()
    imported = {
        node.module or "" if isinstance(node, ast.ImportFrom) else alias.name
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in node.names
    }
    relative = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.ImportFrom) and node.level
    ]
    assert relative == []
    assert not {name for name in imported if name.startswith("rigor_foundry")}
