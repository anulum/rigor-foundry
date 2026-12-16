# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — StandardPack admission tests
"""Admit real signed packs only when they match the pinned registry, licence and trust."""

from __future__ import annotations

import hashlib

import pytest
from signing_fixtures import trust_store
from standards_support import (
    DECISION_SHA256,
    DRY_RUN_VERSION,
    changed_registry,
    compile_pack,
    registry_bytes,
    registry_document,
)

from rigor_foundry.standards_admission import BASELINE_LICENCE, PackAdmission, admit_pack
from rigor_foundry.standards_registry import parse_registry
from rigor_foundry.trust import VerificationTrustStore

_DATA = registry_bytes()
_REGISTRY = parse_registry(_DATA, expected_sha256=hashlib.sha256(_DATA).hexdigest())
_STORE = trust_store("trusted-key")
_DRY_URI = "urn:anulum:ordinantia:dry-run:standards:core"
_DECISION_LICENCE = (
    f"{BASELINE_LICENCE} OR LicenseRef-Commercial (Decision record: sha256:{DECISION_SHA256})"
)


def _admit(
    document: object,
    *,
    store: VerificationTrustStore | None = _STORE,
    decisions: frozenset[str] = frozenset(),
    dry_run: bool = False,
) -> PackAdmission:
    """Admit one document against the test registry."""
    return admit_pack(
        document,
        registry=_REGISTRY,
        trust_store=store,
        decision_digests=decisions,
        dry_run=dry_run,
    )


def test_a_pack_matching_the_registry_with_a_trusted_signature_is_admitted() -> None:
    """Admit a pack whose content, licence and signature all hold."""
    admission = _admit(compile_pack("core"))
    assert admission.admitted
    assert admission.signature_verified
    document = admission.to_dict()
    assert document["refusals"] == []
    assert document["supplied"] is True
    assert document["version"] == "1.0.0"
    assert document["pack_digest"] == compile_pack("core")["pack_digest"]


def test_without_a_trust_store_every_pack_is_refused() -> None:
    """Refuse a pack whose signature nothing was supplied to verify, even in a dry run."""
    for dry_run in (False, True):
        admission = _admit(compile_pack("core"), store=None, dry_run=dry_run)
        assert not admission.admitted
        assert not admission.signature_verified
        assert admission.refusals == (
            "no trust store was supplied, so the signature is unverified",
        )


@pytest.mark.parametrize(("document", "pack_id"), [([], "?"), ({"pack_id": "core"}, "core")])
def test_a_document_that_is_not_a_pack_is_refused(document: object, pack_id: str) -> None:
    """Refuse a document that does not parse as a pack, keeping its identifier when it has one."""
    admission = _admit(document)
    assert not admission.admitted
    assert admission.pack_id == pack_id
    assert admission.refusals[0].startswith("the pack does not parse")
    assert admission.to_dict()["pack_digest"] is None


def _refusals(document: object, *, decisions: frozenset[str] = frozenset()) -> tuple[str, ...]:
    """Return why one document is refused outside a dry run."""
    admission = _admit(document, decisions=decisions)
    assert not admission.admitted
    return admission.refusals


def _extra_core_registry() -> dict[str, object]:
    """Return the registry with one more standard in the core pack."""
    document = registry_document()
    extra = dict(document["standards"][0])
    extra["standard_id"] = "zz-extra"
    document["standards"].append(extra)
    return document


def test_a_correctly_signed_pack_with_another_source_is_refused() -> None:
    """Refuse a validly signed pack whose source digest is not the pinned registry's."""
    assert _refusals(compile_pack("core", source_entries=[])) == (
        "the source digest differs from the one the pinned registry gives",
    )


def test_a_pack_missing_a_control_is_refused() -> None:
    """Refuse a validly signed pack that leaves out one of the registry's controls."""
    assert _refusals(compile_pack("core", drop="sbom-core")) == (
        "the pack lacks control core/sbom-core",
    )


def test_a_pack_adding_or_changing_a_control_is_refused() -> None:
    """Refuse a pack compiled from a different registry, naming each control that differs."""
    added = _refusals(compile_pack("core", document=_extra_core_registry()))
    assert "the pack adds control core/zz-extra" in added
    changed = _refusals(compile_pack("core", document=changed_registry(title="Another title")))
    assert "control core/sbom-core differs from the pinned registry" in changed
    assert "the source digest differs from the one the pinned registry gives" in changed


def test_a_pack_outside_the_registry_is_refused() -> None:
    """Refuse a pack identifier the pinned registry does not hold."""
    admission = admit_pack(
        compile_pack("core"),
        registry={"domain": _REGISTRY["domain"]},
        trust_store=_STORE,
        decision_digests=frozenset(),
        dry_run=False,
    )
    assert admission.refusals == ("the pinned registry has no pack core",)


def test_a_decision_backed_licence_needs_its_sealed_decision() -> None:
    """Admit a decision-backed licence only with the decision it cites."""
    document = compile_pack("core", licence=_DECISION_LICENCE)
    assert _admit(document, decisions=frozenset({DECISION_SHA256})).admitted
    assert _refusals(document) == (
        f"the licence cites owner decision sha256:{DECISION_SHA256}, which was not supplied",
    )
    assert _refusals(compile_pack("core", licence="MIT")) == (
        "the licence 'MIT' is neither the baseline nor backed by an owner decision",
    )


@pytest.mark.parametrize(
    ("version", "source_uri"),
    [
        (DRY_RUN_VERSION, _DRY_URI),
        ("1.0.0", _DRY_URI),
        (DRY_RUN_VERSION, None),
        ("1.1.0-rc1", None),
        ("1.1.0-rc1+build.5", None),
    ],
)
def test_a_dry_run_pack_is_admitted_only_in_a_dry_run(
    version: str, source_uri: str | None
) -> None:
    """Refuse a pack marked dry run by any prerelease version or its source outside a dry run."""
    document = compile_pack("core", version=version, source_uri=source_uri)
    assert _refusals(document) == (
        "a prerelease or dry-run pack is refused outside a dry-run audit",
    )
    admission = _admit(document, dry_run=True)
    assert admission.admitted
    assert admission.dry_run_pack


def test_a_signature_by_an_untrusted_key_is_refused() -> None:
    """Refuse a pack whose signature does not verify against the supplied keys."""
    assert _refusals(compile_pack("core", key_id="other-key")) == (
        "the signature does not verify against the supplied trust store",
    )


def test_build_metadata_alone_does_not_mark_a_prerelease() -> None:
    """Admit a release version that carries only build metadata."""
    admission = _admit(compile_pack("core", version="1.0.0+build.5"))
    assert admission.admitted
    assert not admission.dry_run_pack
