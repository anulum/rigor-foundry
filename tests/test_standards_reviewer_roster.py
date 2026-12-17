# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for the people who may review an assessment
"""Resolve reviewers and a commit's makers to the people of a reviewer roster."""

from __future__ import annotations

import base64
import json
import subprocess
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_contract_support import commit_at, roster, ssh_key_file, timeline, trust_policy

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_reviewer_roster import (
    REVIEWER_ROSTER_SCHEMA,
    parse_reviewer_roster,
    ssh_fingerprint,
    ssh_signer_key,
)
from rigor_foundry.tier0_repository import RepoKind, read_committed_tree

TIMES = timeline()
PEOPLE = roster(
    ("ada", ["Ada Lovelace", "ADA@example.invalid", "seat-ada"], ["ada-key"]),
    ("grace", ["Grace Hopper"], ["grace-key"]),
    ("linus", [], []),
)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _signed(tmp_path: Path, key_id: str) -> str:
    """Return the armoured signature of a real commit SSH-signed with the fixture key."""
    repository = GitRepository.create(tmp_path / "signed")
    repository.write_text("README.md", "# Demo\n")
    commit_at(repository, TIMES.base, "feat: signed", signing_key=ssh_key_file(tmp_path, key_id))
    tree = read_committed_tree(_runner(), "signed", tmp_path / "signed", RepoKind.FLAGSHIP)
    (signature,) = tree.commit_record().signatures
    return signature


def _document(**changes: Any) -> bytes:
    """Return the roster document with top-level changes."""
    document = json.loads(PEOPLE) | changes
    return json.dumps(document).encode()


def test_people_resolve_case_folded_by_identity_and_by_key() -> None:
    """Find a person by any identity in any case, by person identifier and by key."""
    parsed = parse_reviewer_roster(PEOPLE)
    ada = parsed.person_for("ada@EXAMPLE.invalid")
    assert ada is not None and ada.person_id == "ada"
    assert parsed.person_for("ADA") == ada
    assert parsed.person_for("nobody") is None
    assert parsed.owner_of_key("grace-key") == parsed.person_for("Grace Hopper")
    assert parsed.owner_of_key("unknown-key") is None
    assert len(parsed.sha256) == 64


@pytest.mark.parametrize(
    ("document", "message"),
    [
        (b"[]", "exactly schema_version and people"),
        (_document(schema_version="other"), "schema_version is not"),
        (_document(people={}), "people must be a list"),
        (_document(people=[{"person_id": "x"}]), "exactly person_id, identities and key_ids"),
        (_document(people=[{"person_id": " ", "identities": [], "key_ids": []}]), "non-empty"),
        (_document(people=[{"person_id": "x", "identities": "x", "key_ids": []}]), "be a list"),
        (_document(people=[{"person_id": "x", "identities": [""], "key_ids": []}]), "non-empty"),
        (
            _document(people=[{"person_id": "x", "identities": ["a", "a"], "key_ids": []}]),
            "distinct",
        ),
        (
            _document(
                people=[
                    {"person_id": "x", "identities": ["Shared"], "key_ids": []},
                    {"person_id": "y", "identities": ["shared"], "key_ids": []},
                ]
            ),
            "belongs to x and y",
        ),
        (
            _document(
                people=[
                    {"person_id": "x", "identities": [], "key_ids": []},
                    {"person_id": "X", "identities": [], "key_ids": []},
                ]
            ),
            "belongs to x and X",
        ),
        (
            _document(
                people=[
                    {"person_id": "x", "identities": [], "key_ids": ["k"]},
                    {"person_id": "y", "identities": [], "key_ids": ["k"]},
                ]
            ),
            "key k belongs to x and y",
        ),
    ],
)
def test_a_roster_that_could_attribute_one_review_twice_is_refused(
    document: bytes, message: str
) -> None:
    """Refuse a malformed roster and every identity, person or key shared by two people."""
    with pytest.raises(ValueError, match=message):
        parse_reviewer_roster(document)
    assert REVIEWER_ROSTER_SCHEMA == "rigor.standards.reviewer-roster.v1"


def test_a_key_enrolled_to_someone_else_is_refused() -> None:
    """Refuse a policy that enrols a person's key to an identity the person lacks."""
    parsed = parse_reviewer_roster(PEOPLE)
    parsed.check_policy(
        trust_policy(TIMES, "ada-key", "other-key", enrolled={"other-key": "x/someone"})
    )
    with_seat = parse_reviewer_roster(
        roster(("ada", ["RIGOR/seat-ada"], ["ada-key"]), ("grace", [], ["grace-key"]))
    )
    with_seat.check_policy(trust_policy(TIMES, "ada-key", enrolled={"ada-key": "rigor/SEAT-ADA"}))
    with pytest.raises(ValueError, match="enrolled to RIGOR/grace, not to ada"):
        with_seat.check_policy(trust_policy(TIMES, "ada-key", enrolled={"ada-key": "RIGOR/grace"}))


def test_an_unsigned_commit_names_people_but_stays_unattributed() -> None:
    """Resolve a maker's alias to the person, and still call an unsigned commit unattributed.

    The names a commit records are its author's own assertion, so they exclude
    whom they name but cannot show that nobody else made the commit.
    """
    parsed = parse_reviewer_roster(PEOPLE)
    makers = parsed.makers(["seat-ada", "Unlisted Person"], (), trust_policy(TIMES, "ada-key"))
    assert makers.person_ids == {"ada"}
    assert makers.unattributed == "the commit is unsigned"


def test_an_ssh_signer_resolves_by_policy_key_or_by_fingerprint(tmp_path: Path) -> None:
    """Find the signer by the review key's bytes, else by fingerprint, else leave it unknown."""
    parsed = parse_reviewer_roster(PEOPLE)
    policy = trust_policy(TIMES, "ada-key", "grace-key", "unowned-key")
    signature = _signed(tmp_path, "grace-key")
    attributed = parsed.makers([], (signature,), policy)
    assert (attributed.person_ids, attributed.unattributed) == (frozenset({"grace"}), "")
    outsider = _signed(tmp_path / "other", "linus-git-key")
    unknown = parsed.makers([], (outsider,), policy)
    assert unknown.unattributed == "a signer of the commit is no person of the roster"
    assert unknown.person_ids == frozenset()
    both = parsed.makers([], (signature, outsider), policy)
    assert (both.person_ids, bool(both.unattributed)) == (frozenset({"grace"}), True)
    ada = _signed(tmp_path / "ada", "ada-key")
    assert parsed.makers([], (signature, ada), policy).person_ids == {"grace", "ada"}
    blob = ssh_signer_key(outsider)
    assert blob is not None
    by_fingerprint = parse_reviewer_roster(
        roster(("linus", [ssh_fingerprint(blob)], []), ("ada", [], ["ada-key"]))
    )
    assert by_fingerprint.makers([], (outsider,), policy).person_ids == {"linus"}


def test_the_fingerprint_is_the_one_openssh_prints(tmp_path: Path) -> None:
    """Agree with ``ssh-keygen -lf`` on the fingerprint of a real key."""
    key = ssh_key_file(tmp_path, "fingerprint-key")
    public = subprocess.run(  # nosec B603 B607
        ["ssh-keygen", "-y", "-f", str(key)], capture_output=True, text=True, check=True
    ).stdout
    (tmp_path / "key.pub").write_text(public)
    printed = subprocess.run(  # nosec B603 B607
        ["ssh-keygen", "-lf", str(tmp_path / "key.pub")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()[1]
    blob = base64.b64decode(public.split()[1])
    assert ssh_fingerprint(blob) == printed


def _armour(payload: bytes) -> str:
    """Return ``payload`` armoured as an SSH signature."""
    encoded = base64.b64encode(payload).decode()
    return f"-----BEGIN SSH SIGNATURE-----\n{encoded}\n-----END SSH SIGNATURE-----"


@pytest.mark.parametrize(
    "signature",
    [
        "-----BEGIN PGP SIGNATURE-----\niQEz\n-----END PGP SIGNATURE-----",
        "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----",
        "-----BEGIN SSH SIGNATURE-----\n!!!not base64!!!\n-----END SSH SIGNATURE-----",
        _armour(b"NOTSIG\x00\x00\x00\x01"),
        _armour(b"SSHSIG\x00\x00\x00\x01\x00\x00"),
        _armour(b"SSHSIG\x00\x00\x00\x01\x00\x00\x00\x09short"),
    ],
)
def test_a_signature_that_names_no_ssh_key_cannot_be_attributed(signature: str) -> None:
    """Return no key for another kind of signature or an unreadable one, and attribute nobody."""
    assert ssh_signer_key(signature) is None
    makers = parse_reviewer_roster(PEOPLE).makers([], (signature,), trust_policy(TIMES, "ada-key"))
    assert makers.unattributed


@pytest.mark.parametrize(
    "blob",
    [
        b"\x00\x00\x00\x0bssh-ed25519\x00\x00",
        b"\x00\x00",
        b"\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x01x",
    ],
)
def test_a_readable_signature_around_a_malformed_key_cannot_be_attributed(blob: bytes) -> None:
    """Leave the signer unknown for a cut-short key or another key type no one lists."""
    length = len(blob).to_bytes(4, "big")
    signature = _armour(b"SSHSIG\x00\x00\x00\x01" + length + blob)
    assert ssh_signer_key(signature) == blob
    makers = parse_reviewer_roster(PEOPLE).makers([], (signature,), trust_policy(TIMES, "ada-key"))
    assert makers.unattributed
