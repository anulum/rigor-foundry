# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — signed completion evidence
"""Exercise the public reader with real signatures over real work records."""

from __future__ import annotations

import base64
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from release_export_support import (
    REPOSITORY,
    Completion,
    Release,
    build_release,
    completion,
    registration,
    second_item,
    sha256,
)
from repository_audit_git_repository import GitRepository

from rigor_foundry.completion_receipts import ReceiptCheck, check_completion_receipts
from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256


@pytest.fixture(scope="module")
def release(tmp_path_factory: pytest.TempPathFactory) -> Release:
    """Build a real two-commit history with an audited release and a root."""
    return build_release(tmp_path_factory.mktemp("history") / "demo")


@pytest.fixture(scope="module")
def example(release: Release) -> Completion:
    """Use a single service for the different items of this repository."""
    return completion(release.repository, release.tree.revision)


@pytest.fixture
def case(example: Completion) -> Completion:
    """Give each test its own statement, work item and register."""
    return replace(
        example,
        statement=deepcopy(example.statement),
        definition=deepcopy(example.definition),
        register=deepcopy(example.register),
    )


def _check(case: Completion, **changes: Any) -> ReceiptCheck:
    """Submit the current statement, signed after any change made by a test."""
    return check_completion_receipts(repository=REPOSITORY, **{**case.inputs(), **changes})


def _include_outputs(case: Completion) -> None:
    """Exercise optional records, where the reader checks form without granting authority."""
    predicate = case.statement["predicate"]
    predicate["artifacts"] = [{"name": "archive"}]
    predicate["conformance_evidence"] = [
        {
            "tool": "checker",
            "version": "1.0",
            "executable_sha256": sha256("checker"),
            "report_sha256": sha256("report"),
        }
    ]
    predicate["publications"] = [
        {
            "kind": "release_asset",
            "version": "1.0",
            "identifier": "demo",
            "files": [{}],
            "independent_build_record": "build-7",
            "verified_by_seat": "seat-7",
            "verified_at_utc": "2026-12-31T00:02:03Z",
            "attestation": "record",
            "tag_object": None,
        }
    ]
    predicate["delivery"] = {
        "status": "accepted",
        "partner_profile": "partner",
        "accepted_at_utc": "2026-12-31T04:00:00+01:00",
    }
    predicate["reviews"][0].update(
        diversity_status="cross_vendor",
        blind_commit_sha256=sha256("independent review"),
        blind_committed_at_utc="2026-12-30T09:38:00Z",
        revealed_at_utc=None,
    )
    predicate["segments"][0]["measured_resources"] = {"hours": 0.5}
    predicate["segments"][0]["transcripts"][0]["transcript_sha256"] = sha256("run")
    predicate["landing"]["landing_permission_record"] = "permit"
    predicate["work"][0]["commit_signature"] = {"verified": True}


def test_the_complete_statement_binds_the_exact_review(case: Completion, release: Release) -> None:
    """The two halves may arrive in either order, and every supplied byte counts."""
    _include_outputs(case)
    body = case.signed()
    body["dsse_envelope"]["signatures"].reverse()
    result = _check(case, receipts=(json.dumps(body, indent=2).encode(),))
    assert result.digests == (jcs_sha256(body),)
    assert result.unchecked_repositories == 0
    (work,) = result.work
    assert work.commit == release.tree.revision
    assert work.canonical_base == work.base
    assert work.tree == release.repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()


def test_items_match_by_name_without_reordering_receipt_digests(case: Completion) -> None:
    """Look up work items by id and preserve the order of receipts."""
    other = second_item(case)
    a, b = case.signed(), other.signed()
    result = _check(
        case,
        receipts=(canonical_json_bytes(b), canonical_json_bytes(a)),
        definitions=(
            canonical_json_bytes(case.definition),
            canonical_json_bytes(other.definition),
        ),
    )
    assert result.digests == (jcs_sha256(b), jcs_sha256(a))


@pytest.mark.parametrize("part", ["receipts", "definitions", "service_key", "repositories"])
def test_repeated_names_even_in_nested_objects_are_refused(case: Completion, part: str) -> None:
    """No input may silently overwrite a JSON member."""
    bad = b'{"inside":{"private-name":0,"private-name":1}}'
    value = (bad,) if part in ("definitions", "receipts") else bad
    with pytest.raises(ValueError, match="repeated member") as error:
        _check(case, **{part: value})
    assert "private-name" not in str(error.value)


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ("_type", "other", "completion_receipt.v1"),
        ("predicateType", "other", "completion_receipt.v1"),
        ("subject", [], "one subject"),
        ("subject.0.name", "TEST-9", "subject differs"),
        ("subject.0.digest.sha256", "ABC", "SHA-256"),
        ("predicate.item_id", "bad/id", "one subject"),
        ("predicate.artifacts.0", [], "expected an object"),
        ("predicate.event_chain_head", "a" * 63, "SHA-256"),
        ("predicate.gates.0.status", "failed", "unsuccessful"),
        ("predicate.gates.0.gate_id", "other", "missing acceptance"),
        ("predicate.segments", [], "array"),
        ("predicate.segments.0.ended_by", "done", "unknown value"),
        ("predicate.segments.0.ended_at_utc", "2026-12-30", "invalid timestamp"),
        ("predicate.segments.0.ended_at_utc", "2026-12-30T09:30:00Z ", "invalid timestamp"),
        ("predicate.segments.0.started_at_utc", "2026-02-30T09:00:00Z", "day"),
        ("predicate.segments.0.measured_resources", False, "expected an object"),
        ("predicate.segments.0.transcripts.0.model_id", "x", "short model_id"),
        ("predicate.segments.0.transcripts.0.transcript_sha256", "x", "SHA-256"),
        ("predicate.landing.scratch_reaped_bytes_remaining", True, "integer"),
        ("predicate.landing.transcripts", [], "array"),
        ("predicate.landing.remote_sync_status", "copied", "unknown value"),
        ("predicate.landing.landed_at_utc", "2026-12-31T00:00:00+01:00", "invalid timestamp"),
        ("predicate.delivery.accepted_at_utc", "2026-12-31T00:00:00+26:00", "invalid timestamp"),
        ("predicate.delivery.status", "lost", "unknown value"),
        ("predicate.publications.0.kind", "public", "unknown value"),
        ("predicate.publications.0.files.0", None, "expected an object"),
        ("predicate.conformance_evidence.0.report_sha256", "x", "SHA-256"),
        ("predicate.reviews", [], "one final review"),
        ("predicate.reviews.0.disposition", "changes_requested", "final review"),
        ("predicate.reviews.0.qualification", "some caveat", "qualification"),
        ("predicate.reviews.0.review_record_sha256", "0" * 64, "review does not bind"),
        ("predicate.reviews.0.transcripts.0.session_id", "different", "review does not bind"),
        ("predicate.reviews.0.diversity_status", None, "unknown value"),
        ("predicate.reviews.0.blind_commit_sha256", "bad", "SHA-256"),
        ("predicate.work.0.trailers.0", False, "trailer"),
        ("predicate.work.0.tree", "0" * 64, "mixed Git"),
        ("predicate.work.0.commit", "HEAD", "Git object"),
        ("predicate.work.0.repository", "Demo-Repo", "work repository"),
        ("predicate.work.0.repository", "demo", "work repository"),
    ],
)
def test_a_single_wrong_value_in_a_signed_statement(
    case: Completion, path: str, value: object, message: str
) -> None:
    """A correct pair of signatures does not make a malformed statement usable."""
    _include_outputs(case)
    cursor: Any = case.statement
    *parts, name = path.split(".")
    for part in parts:
        cursor = cursor[int(part) if part.isdigit() else part]
    cursor[int(name) if name.isdigit() else name] = value
    with pytest.raises(ValueError, match=message):
        _check(case)


@pytest.mark.parametrize("missing", [False, True])
@pytest.mark.parametrize(
    "path",
    [
        "",
        "subject.0",
        "subject.0.digest",
        "predicate",
        "predicate.segments.0",
        "predicate.segments.0.transcripts.0",
        "predicate.landing",
        "predicate.publications.0",
        "predicate.delivery",
        "predicate.conformance_evidence.0",
        "predicate.reviews.0",
        "predicate.work.0",
    ],
)
def test_closed_statement_records(case: Completion, path: str, missing: bool) -> None:
    """Remove a required field or add an unknown one, then sign the changed statement."""
    _include_outputs(case)
    row: Any = case.statement
    for part in path.split(".") if path else ():
        row = row[int(part) if part.isdigit() else part]
    if missing:
        del row[next(iter(row))]
    else:
        row["future"] = 1
    with pytest.raises(ValueError, match="missing or unexpected field"):
        _check(case)


@pytest.mark.parametrize(
    "part",
    ["outer", "envelope", "signature", "version", "media", "label", "stem", "extra", "missing"],
)
def test_receipt_and_signature_shape(case: Completion, part: str) -> None:
    """Check the fields outside the signed statement independently."""
    data = case.signed()
    envelope = data["dsse_envelope"]
    signatures = envelope["signatures"]
    if part in {"outer", "envelope", "signature"}:
        {"outer": data, "envelope": envelope, "signature": signatures[0]}[part]["more"] = True
    elif part == "version":
        data["schema_version"] = "completion_receipt.v2"
    elif part == "media":
        envelope["payloadType"] = "application/json"
    elif part == "label":
        signatures[0]["algorithm"] = "ml-dsa-65"
    elif part == "stem":
        signatures[1]["keyid"] = signatures[1]["keyid"].replace(":e4:", ":e5:")
    elif part == "extra":
        signatures.append(signatures[0])
    else:
        signatures.pop()
    with pytest.raises(ValueError, match=r"field|completion_receipt\.v1|service signature"):
        _check(case, receipts=(canonical_json_bytes(data),))


@pytest.mark.parametrize("index", [0, 1])
def test_both_halves_must_sign_the_same_message(case: Completion, index: int) -> None:
    """Replace just one half with a genuine signature over different work."""
    data = case.signed()
    other = second_item(case).signed()
    data["dsse_envelope"]["signatures"][index] = other["dsse_envelope"]["signatures"][index]
    with pytest.raises(ValueError, match="invalid completion receipt signature"):
        _check(case, receipts=(canonical_json_bytes(data),))


def test_even_a_signed_extra_newline_is_refused(case: Completion) -> None:
    """The signed bytes must equal the RFC 8785 bytes of the statement."""
    data = case.signed(canonical_json_bytes(case.statement) + b"\n")
    with pytest.raises(ValueError, match="canonical statement"):
        _check(case, receipts=(canonical_json_bytes(data),))


def test_base64_has_one_spelling(case: Completion) -> None:
    """A different last quartet can decode to the same byte."""
    data = case.signed()
    row = data["dsse_envelope"]["signatures"][0]
    text = row["sig"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert text.endswith("==")
    row["sig"] = text[:-3] + alphabet[alphabet.index(text[-3]) + 1] + "=="
    assert base64.b64decode(text) == base64.b64decode(row["sig"])
    with pytest.raises(ValueError, match="non-canonical base64"):
        _check(case, receipts=(canonical_json_bytes(data),))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema", "gotm-key-bundle.v2"),
        ("role", "rigor_gate"),
        ("epoch", True),
        ("epoch", 0),
        ("algs", ["ml-dsa-65", "ed25519"]),
        ("unknown", True),
        ("pubkeys", {}),
    ],
)
def test_a_bundle_names_one_exact_service(case: Completion, field: str, value: object) -> None:
    """The verifier cannot substitute the gate role or a different key format."""
    bundle = {**case.public_bundle(), field: value}
    with pytest.raises(ValueError, match=r"epoch|uwg_service|field"):
        _check(case, service_key=canonical_json_bytes(bundle))


@pytest.mark.parametrize("qualified", [False, True])
def test_review_floor_on_each_gate(case: Completion, qualified: bool) -> None:
    """A default gate permits qualified review, a single exact gate raises the floor."""
    required = case.definition["acceptance"]
    del required[0]["required_verification"]
    predicate = case.statement["predicate"]
    review = predicate["reviews"][0]
    if qualified:
        review.update(disposition="verified_qualified", qualification="limited to local evidence")
    case.bind_review()
    assert len(_check(case).work) == 1
    # An extra recorded gate still has to pass.
    predicate["gates"].append({"gate_id": "second", "status": "fail"})
    with pytest.raises(ValueError, match="unsuccessful"):
        _check(case)
    predicate["gates"][1]["status"] = "pass"
    assert len(_check(case).work) == 1
    required.append(
        {"gate_id": "second", "kind": "command", "required_verification": "verified_exact"}
    )
    case.bind_review()
    if qualified:
        with pytest.raises(ValueError, match="required verification"):
            _check(case)
        review["qualification"] = " "
        with pytest.raises(ValueError, match="qualification"):
            _check(case)
    else:
        assert len(_check(case).work) == 1


@pytest.mark.parametrize(
    "change", ["definition", "candidate", "pin", "name", "version", "duplicate"]
)
def test_neither_the_subject_nor_the_definition_can_drift(case: Completion, change: str) -> None:
    """A freshly hashed replacement still needs the review of that exact definition."""
    if change == "definition":
        case.definition["outcome"] = "Another outcome"
        case.definition.pop("definition_sha256")
        case.definition["definition_sha256"] = jcs_sha256(case.definition)
    elif change == "candidate":
        case.statement["subject"][0]["digest"]["sha256"] = sha256("another bundle")
    elif change == "pin":
        case.definition["definition_sha256"] = sha256("unrelated item")
    elif change == "name":
        case.definition["id"] = "TEST-7"
    elif change == "version":
        case.definition["schema_version"] = "work_item.v2"
        case.bind_review()
    else:
        case.definition["acceptance"] *= 2
    with pytest.raises(
        ValueError, match=r"review does not bind|stale definition|work item|work_item|repeated"
    ):
        _check(case)


def test_a_recorded_gate_may_say_more_but_never_less(case: Completion) -> None:
    """The format leaves a recorded gate open, so only its name and its pass are needed."""
    (gate,) = case.statement["predicate"]["gates"]
    gate["report"] = {"sha256": sha256("log")}
    assert len(_check(case).work) == 1
    del gate["status"]
    with pytest.raises(ValueError, match="unsuccessful"):
        _check(case)
    gate["status"] = "pass"
    del gate["gate_id"]
    with pytest.raises(ValueError, match="gate_id"):
        _check(case)


def test_every_required_gate_needs_its_own_pass(case: Completion) -> None:
    """One recorded gate does not answer for another one of the same definition."""
    case.definition["acceptance"].append({"gate_id": "second", "kind": "command"})
    case.bind_review()
    with pytest.raises(ValueError, match="missing acceptance gate"):
        _check(case)
    case.statement["predicate"]["gates"].append({"gate_id": "second", "status": "pass"})
    assert len(_check(case).work) == 1


@pytest.mark.parametrize("name", ["work", "reviews", "gates", "subject"])
def test_repeated_records_are_refused(case: Completion, name: str) -> None:
    """Repeated claims of the same work or decision are ambiguous."""
    parent = case.statement if name == "subject" else case.statement["predicate"]
    parent[name] *= 2
    with pytest.raises(ValueError, match=r"repeated|one subject|one final review"):
        _check(case)


def test_one_receipt_for_each_definition(case: Completion) -> None:
    """Duplicate receipts, a second completion, excess work items and missing evidence fail."""
    data = case.inputs()
    same = data["receipts"][0]
    with pytest.raises(ValueError, match="missing completion receipts"):
        _check(case, receipts=())
    with pytest.raises(ValueError, match="repeated completion"):
        _check(case, receipts=(same, same))
    case.statement["predicate"]["event_chain_head"] = sha256("another landing")
    with pytest.raises(ValueError, match="repeated completion"):
        _check(case, receipts=(same, canonical_json_bytes(case.signed())))
    with pytest.raises(ValueError, match="distinct work_item"):
        _check(case, definitions=data["definitions"] * 2)
    other = second_item(case)
    with pytest.raises(ValueError, match="no receipt"):
        _check(case, definitions=(*data["definitions"], canonical_json_bytes(other.definition)))


@pytest.mark.parametrize(
    "remote",
    [
        "https://github.com/anulum/demo.git",
        "git@github.com:anulum/demo",
        "ssh://git@github.com/anulum/demo.git",
    ],
)
def test_registered_git_addresses(case: Completion, remote: str) -> None:
    """A registered URL must name exactly the owner and repository of the capture."""
    case.register["repositories"][0]["remote"] = remote
    assert len(_check(case).work) == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("remote", None),
        ("remote", "https://github.com/Anulum/demo"),
        ("remote", "https://github.com/anulum/demo/"),
        ("remote", "https://github.com/anulum/.."),
        ("remote", "https://example.invalid/anulum/demo.git"),
        ("remote", "anulum/demo"),
        ("repo_key", "DEMO-repo"),
        ("repo_key", "other"),
        ("has_git", False),
        ("has_git", 1),
    ],
)
def test_no_remote_guess_or_alias(case: Completion, field: str, value: object) -> None:
    """A null remote, different spelling or unregistered name cannot bind the capture."""
    case.register["repositories"][0][field] = value
    with pytest.raises(ValueError, match=r"repository|repositories|GitHub"):
        _check(case)


def test_the_register_is_unambiguous(case: Completion) -> None:
    """Both equivalent remotes and duplicated keys would make the match ambiguous."""
    entries = case.register["repositories"]
    entries.append(registration("demo-repo", None))
    with pytest.raises(ValueError, match="repeated repository key"):
        _check(case)
    entries[1] = registration("another", "git@github.com:anulum/DEMO.git")
    with pytest.raises(ValueError, match="ambiguous"):
        _check(case)
    entries[1] = {**registration("notes", "git@github.com:anulum/notes.git"), "has_git": False}
    with pytest.raises(ValueError, match="inapplicable"):
        _check(case)
    entries.pop()
    entries[0].pop("remote")
    with pytest.raises(ValueError, match="remote or null"):
        _check(case)
    case.register["schema_version"] = "2.0"
    with pytest.raises(ValueError, match=r"version 1\.0"):
        _check(case)


def test_omitted_landing_transcripts_and_a_delivery_without_partner(case: Completion) -> None:
    """Only the segment and review always supply transcript references."""
    predicate = case.statement["predicate"]
    del predicate["landing"]["transcripts"]
    predicate["delivery"] = {"status": "not_applicable"}
    assert len(_check(case).digests) == 1


def test_a_registered_local_project_without_git_cannot_claim_a_commit(case: Completion) -> None:
    """Listing a non-Git target in the definition cannot give it a Git history."""
    key = "support"
    case.register["repositories"].append({**registration(key, None), "has_git": False})
    case.definition["repositories"].append(key)
    case.bind_review()
    work = case.statement["predicate"]["work"]
    work.append({**work[0], "repository": key})
    with pytest.raises(ValueError, match="work repository"):
        _check(case)


def test_work_outside_the_definition_is_refused(case: Completion) -> None:
    """A registered repository that the item does not name cannot receive its work."""
    case.register["repositories"].append(registration("bystander", None))
    work = case.statement["predicate"]["work"]
    work.append({**work[0], "repository": "bystander"})
    with pytest.raises(ValueError, match="unrelated"):
        _check(case)
    case.definition["repositories"].append("bystander")
    case.bind_review()
    assert _check(case).unchecked_repositories == 1
    work.pop(0)
    with pytest.raises(ValueError, match="no work for this repository"):
        _check(case)


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_the_reader_accepts_both_git_formats_with_a_single_base(
    tmp_path: Path, algorithm: str
) -> None:
    """Read the two work formats independently of the audit's SHA-1 restriction."""
    repository = GitRepository.create(tmp_path / "demo", object_format=algorithm)
    repository.write_text("source.txt", "original")
    base = repository.commit()
    repository.write_text("source.txt", "changed")
    tip = repository.commit()
    case = completion(repository, tip)
    row = case.statement["predicate"]["work"][0]
    del row["base_tree"], row["canonical_base"]
    (work,) = _check(case).work
    assert work.commit == tip
    assert len(work.commit) == (64 if algorithm == "sha256" else 40)
    assert work.canonical_base == work.base == base
    assert work.base_tree is None


def test_top_level_work_items_are_objects(case: Completion) -> None:
    """A list of work items is not a work item file."""
    with pytest.raises(ValueError, match="work item is not an object"):
        _check(case, definitions=(b"[]",))
