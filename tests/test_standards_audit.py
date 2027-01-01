# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — standards audit tests, in process and through the CLI
"""Audit a real commit against every registry control and its claims, failing closed."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from signing_fixtures import trust_store
from standards_support import (
    DECISION_SHA256,
    DECISION_TEXT,
    DRY_RUN_VERSION,
    EVIDENCE_MAP_BYTES,
    EVIDENCE_MAP_SHA256,
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    parsed_profile,
    profile,
    profile_v2,
    registry_bytes,
    tier0_result_for,
)

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_audit import (
    CONTRADICTED,
    NO_SIGNER_BINDING,
    STANDARDS_RESULT_SCHEMA,
    StandardsAuditError,
    StandardsClaims,
    StandardsInputs,
    audit_standards,
)
from rigor_foundry.standards_claims import PINNED_EVIDENCE_MAP_SHA256, parse_practice_mapping
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree
from rigor_foundry.tier0_result import Tier0Result

_DATA = registry_bytes()
_DIGEST = hashlib.sha256(_DATA).hexdigest()
_STORE = trust_store("trusted-key")
REUSE = b"version = 1\n"
REUSE_SHA = hashlib.sha256(REUSE).hexdigest()
CONTROLS = [
    "core/demo-licensing",
    "core/market-law",
    "core/sbom-core",
    "core/signed-releases",
    "domain/audio-safety",
    "domain/demo-badged",
    "domain/future-crypto",
    "domain/site-access",
]
CLAIMS = {
    "standards": [
        {
            "standard_id": "demo-licensing",
            "status": "implements",
            "checker_rows": ["F38"],
            "evidence_artifacts": [{"path": "REUSE.toml", "sha256": REUSE_SHA}],
            "evidence_sha256": REUSE_SHA,
        },
        {
            "standard_id": "demo-badged",
            "status": "implements",
            "evidence_sha256": REUSE_SHA,
        },
    ]
}
MAPPING = {
    "schema_version": "rigor.practice-mapping.v1",
    "standard_id": "demo-badged",
    "edition_or_version": "2024",
    "repository": "demo",
    "practice_set_sha256": "c" * 64,
    "practices": [
        {
            "practice_id": "basics",
            "outcome": "met",
            "evidence": [{"reference": "x", "sha256": REUSE_SHA}],
        }
    ],
}


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


@dataclass(frozen=True)
class Subject:
    """A real committed repository with the files the claims name."""

    root: Path
    tree: CommittedTree


@pytest.fixture
def subject(tmp_path: Path) -> Subject:
    """Commit REUSE evidence and the standards profile into a new repository."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_bytes("REUSE.toml", REUSE)
    repository.write_text("standards/profile.json", json.dumps(CLAIMS))
    repository.commit()
    tree = read_committed_tree(_runner(), "demo", tmp_path / "demo", RepoKind.FLAGSHIP)
    return Subject(tmp_path / "demo", tree)


def _inputs(
    subject: Subject,
    *,
    tier0: Tier0Result | None = None,
    packs: Sequence[object] | None = None,
    profile_document: dict[str, Any] | None = None,
    with_profile: bool = True,
    dry_run: bool = True,
    claims: StandardsClaims | None = None,
) -> StandardsInputs:
    """Return complete audit inputs over the test registry, a dry run unless asked otherwise."""
    return StandardsInputs(
        tier0=tier0 or tier0_result_for(subject.tree.revision),
        tree=subject.tree,
        registry_data=_DATA,
        registry_sha256=_DIGEST,
        packs=packs if packs is not None else [compile_pack("core"), compile_pack("domain")],
        profile=parsed_profile(profile_document) if with_profile else None,
        profile_sha256="2" * 64 if with_profile else None,
        trust_store=_STORE,
        decision_digests=frozenset(),
        dry_run=dry_run,
        audited_at=datetime.now(UTC),
        claims=claims,
    )


def _audit(inputs: StandardsInputs) -> Any:
    """Return the result after a JSON round trip, which it must survive unchanged."""
    result = audit_standards(inputs)
    assert json.loads(json.dumps(result)) == result
    return json.loads(json.dumps(result))


def _codes(control: dict[str, Any]) -> list[str]:
    """Return the reason codes of one control."""
    return [reason["code"] for reason in control["reasons"]]


def test_every_registry_control_is_check_with_coded_reasons(subject: Subject) -> None:
    """Cover every control, join the in-process Tier 0 result and fail closed without claims."""
    tier0 = tier0_result_for(subject.tree.revision)
    result = _audit(_inputs(subject, tier0=tier0))
    assert result["schema_version"] == STANDARDS_RESULT_SCHEMA
    assert (result["repository"], result["commit_sha"]) == ("demo", subject.tree.revision)
    assert (result["verdict"], result["verdict_reason"], result["dry_run"]) == (
        "check",
        NO_SIGNER_BINDING,
        True,
    )
    assert result["tier0"] == tier0.to_dict()
    assert [item["control_id"] for item in result["controls"]] == CONTROLS
    assert {item["status"] for item in result["controls"]} == {"check"}
    assert _codes(result["controls"][0]) == [
        "pack-admitted",
        "applicability-applicable",
        "no-claim",
        "no-signer-binding",
    ]
    assert result["applicability_counts"] == {"applicable": 6, "not-applicable": 2, "unknown": 0}
    assert [pack["source_digest"] for pack in result["packs"]] == [
        compile_pack("core")["source_digest"],
        compile_pack("domain")["source_digest"],
    ]
    assert result["inputs"]["standards_profile_sha256"] is None


def test_a_missing_or_refused_pack_cannot_shrink_the_audit(subject: Subject) -> None:
    """Keep every control of a pack that was refused or not supplied, and say why."""
    result = _audit(_inputs(subject, packs=[compile_pack("core", key_id="other-key")]))
    codes = {item["control_id"]: item["reasons"][0]["code"] for item in result["controls"]}
    assert list(codes) == CONTROLS
    assert codes["core/sbom-core"] == "pack-refused"
    assert codes["domain/site-access"] == "pack-not-supplied"


def test_without_a_profile_every_control_is_of_unknown_applicability(subject: Subject) -> None:
    """Read no applicability from an absent profile and record no profile digest."""
    result = _audit(_inputs(subject, with_profile=False))
    assert result["applicability_counts"] == {"applicable": 0, "not-applicable": 0, "unknown": 8}
    assert result["inputs"]["repository_profile_sha256"] is None


def test_a_dry_run_is_labelled_on_the_result(subject: Subject) -> None:
    """Label a dry run so that no consumer can read it as a production result."""
    dry = [
        compile_pack(
            pack_id,
            version=DRY_RUN_VERSION,
            source_uri=f"urn:anulum:ordinantia:dry-run:standards:{pack_id}",
        )
        for pack_id in ("core", "domain")
    ]
    result = _audit(_inputs(subject, packs=dry))
    assert result["dry_run"] is True
    assert all(pack["dry_run_pack"] and pack["admitted"] for pack in result["packs"])


def test_inputs_that_name_no_commit_or_another_subject_are_refused(subject: Subject) -> None:
    """Refuse an unborn head, a test-registry production audit, a foreign profile and a repeat pack."""
    with pytest.raises(StandardsAuditError, match="unborn head"):
        audit_standards(_inputs(subject, tier0=tier0_result_for("")))
    with pytest.raises(StandardsAuditError, match="admitted only in a dry run"):
        audit_standards(_inputs(subject, dry_run=False))
    with pytest.raises(StandardsAuditError, match="the repository profile is for other"):
        audit_standards(_inputs(subject, profile_document=profile(repository="other")))
    with pytest.raises(StandardsAuditError, match="pack core was supplied twice"):
        audit_standards(_inputs(subject, packs=[compile_pack("core"), compile_pack("core")]))


def _claims(
    document: dict[str, Any], *, bound: bool, evidence_map_sha256: str = EVIDENCE_MAP_SHA256
) -> StandardsClaims:
    """Return claims from one profile document, with the synthetic evidence map."""
    return StandardsClaims(
        profile_data=json.dumps(document).encode(),
        bound=bound,
        mappings={},
        evidence_map_data=EVIDENCE_MAP_BYTES,
        evidence_map_sha256=evidence_map_sha256,
    )


def test_a_bound_claim_that_is_contradicted_makes_a_gap(subject: Subject) -> None:
    """Prove a gap for a bound claim without its mapping or badge; a supported claim stays check."""
    result = _audit(_inputs(subject, claims=_claims(CLAIMS, bound=True)))
    controls = {item["control_id"]: item for item in result["controls"]}
    assert controls["core/demo-licensing"]["status"] == "check"
    assert _codes(controls["core/demo-licensing"])[2:] == [
        "association-unverified",
        "assessment-missing",
        "no-signer-binding",
    ]
    assert controls["core/demo-licensing"]["evidence_contract"] is None
    assert controls["domain/demo-badged"]["status"] == "gap"
    assert "mapping-missing" in _codes(controls["domain/demo-badged"])
    assert (result["verdict"], result["verdict_reason"]) == ("gap", CONTRADICTED)
    assert result["inputs"]["standards_profile_bound"] is True
    assert (
        result["inputs"]["standards_profile_sha256"]
        == hashlib.sha256(json.dumps(CLAIMS).encode()).hexdigest()
    )
    assert result["inputs"]["evidence_map_sha256"] == EVIDENCE_MAP_SHA256
    assert (
        result["inputs"]["tier0_result_sha256"]
        == hashlib.sha256(tier0_result_for(subject.tree.revision).to_json().encode()).hexdigest()
    )


def test_an_unbound_claim_is_at_most_check(subject: Subject) -> None:
    """Keep a contradicted claim open when the profile is not bound to the commit."""
    result = _audit(_inputs(subject, claims=_claims(CLAIMS, bound=False)))
    openssf = next(
        item for item in result["controls"] if item["control_id"] == "domain/demo-badged"
    )
    assert openssf["status"] == "check"
    assert "profile-not-bound" in _codes(openssf)
    assert result["verdict"] == "check"


@pytest.mark.parametrize(
    ("fields", "message"),
    [({"repository": "other"}, "is for other"), ({"commit_sha": "f" * 40}, "is for commit")],
)
def test_a_profile_naming_another_subject_is_refused(
    subject: Subject, fields: dict[str, str], message: str
) -> None:
    """Refuse a profile that names another repository or commit."""
    with pytest.raises(StandardsAuditError, match=message):
        audit_standards(_inputs(subject, claims=_claims({**CLAIMS, **fields}, bound=False)))


def _write(directory: Path, name: str, value: object) -> Path:
    """Write one JSON input file and return its path."""
    path = directory / name
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _command(directory: Path, subject: Subject, *extra: str) -> list[str]:
    """Return a complete dry-run standards-audit command line over files in ``directory``."""
    (directory / "standards.json").write_bytes(_DATA)
    (directory / "tier0-profile.json").write_bytes(TIER0_PROFILE_BYTES)
    (directory / "decision.md").write_bytes(DECISION_TEXT)
    return [
        "standards-audit",
        "--profile",
        str(directory / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(subject.root),
        "--registry",
        str(directory / "standards.json"),
        "--registry-sha256",
        _DIGEST,
        "--pack",
        str(_write(directory, "core.json", compile_pack("core"))),
        "--pack",
        str(_write(directory, "domain.json", compile_pack("domain"))),
        "--repository-profile",
        str(_write(directory, "profile.json", profile())),
        "--trust-store",
        str(_write(directory, "trust.json", _STORE.to_dict())),
        "--owner-decision",
        str(directory / "decision.md"),
        "--dry-run",
        *extra,
    ]


def _map_file(directory: Path) -> Path:
    """Write the synthetic evidence map and return its path."""
    path = directory / "evidence-map.json"
    path.write_bytes(EVIDENCE_MAP_BYTES)
    return path


def test_the_command_audits_the_commit_with_its_own_tier0_result(
    tmp_path: Path, subject: Subject
) -> None:
    """Compute Tier 0 in the run, read the in-tree claims bound to the commit, and bind inputs."""
    mapping = _write(tmp_path, "mapping.json", MAPPING)
    out = tmp_path / "result.json"
    command = _command(
        tmp_path,
        subject,
        "--standards-profile-path",
        "standards/profile.json",
        "--practice-mapping",
        str(mapping),
        "--evidence-map",
        str(_map_file(tmp_path)),
        "--evidence-map-sha256",
        EVIDENCE_MAP_SHA256,
        "--out",
        str(out),
    )
    assert main(command) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["tier0"]["commit_sha"] == subject.tree.revision
    assert result["tier0"]["profile_sha256"] == TIER0_PROFILE_SHA256
    assert result["inputs"]["standards_profile_bound"] is True
    assert result["inputs"]["practice_mapping_sha256"] == [
        parse_practice_mapping(mapping.read_bytes()).sha256
    ]
    assert result["inputs"]["owner_decision_sha256"] == [DECISION_SHA256]
    assert result["verdict"] == "gap"


def test_the_command_reads_an_external_profile_as_unbound(
    tmp_path: Path, subject: Subject, capsys: pytest.CaptureFixture[str]
) -> None:
    """Print the result and keep the claims of an external profile unbound."""
    external = _write(tmp_path, "claims.json", CLAIMS)
    assert main(_command(tmp_path, subject, "--standards-profile", str(external))) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["inputs"]["standards_profile_bound"], result["verdict"]) == (False, "check")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("drop-pin", "not the pinned"),
        ("no-dry-run", "admitted only in a dry run"),
        ("absent-profile", "is not in the audited commit"),
        ("mapping-alone", "need a standards profile"),
    ],
)
def test_the_command_refuses_inputs_it_cannot_trust(
    tmp_path: Path, subject: Subject, capsys: pytest.CaptureFixture[str], change: str, message: str
) -> None:
    """Refuse an unpinned or self-pinned registry, an absent profile and a mapping alone."""
    command = _command(tmp_path, subject)
    if change == "drop-pin":
        position = command.index("--registry-sha256")
        del command[position : position + 2]
    elif change == "no-dry-run":
        command.remove("--dry-run")
    elif change == "absent-profile":
        command += ["--standards-profile-path", "standards/absent.json"]
    else:
        command += ["--practice-mapping", str(_write(tmp_path, "mapping.json", MAPPING))]
    assert main(command) == 2
    assert message in capsys.readouterr().err


def test_the_command_refuses_a_misspelt_scope_domain(
    tmp_path: Path, subject: Subject, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rule for websites is not left out because of a typing error in the profile."""
    document = profile(scope_domains=["general", "web-publish"])
    command = _command(tmp_path, subject)
    command[command.index("--repository-profile") + 1] = str(
        _write(tmp_path, "misspelt.json", document)
    )
    assert main(command) == 2
    printed = capsys.readouterr()
    assert not printed.out
    assert "scope_domains names ['web-publish'], and the registry has only" in printed.err


def test_the_command_reads_the_kind_that_the_registry_names(
    tmp_path: Path, subject: Subject, capsys: pytest.CaptureFixture[str]
) -> None:
    """A website gets the rule for websites, a tool does not, and a typing error stops."""
    for kind, expected in (
        ("website", "applicable"),
        ("tool", "not-applicable"),
        ("web-site", None),
    ):
        document = profile_v2(scope_domains=["web-publishing"], kind=kind)
        command = _command(tmp_path, subject)
        command[command.index("--repository-profile") + 1] = str(
            _write(tmp_path, f"{kind}.json", document)
        )
        assert main(command) == (2 if expected is None else 0)
        printed = capsys.readouterr()
        if expected is None:
            assert "kind must be one that the registry names: ['tool', 'website']" in printed.err
        else:
            entries = {row["control_id"]: row for row in json.loads(printed.out)["controls"]}
            assert entries["domain/site-access"]["applicability"] == expected


def test_the_command_without_profile_or_trust_store_refuses_and_leaves_unknown(
    tmp_path: Path, subject: Subject
) -> None:
    """Refuse every pack without a trust store and leave applicability unknown without a profile."""
    command = _command(tmp_path, subject)
    for option in ("--repository-profile", "--trust-store"):
        position = command.index(option)
        del command[position : position + 2]
    out = tmp_path / "open.json"
    assert main([*command, "--out", str(out)]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["applicability_counts"]["unknown"] == 8
    assert result["inputs"]["trust_store_digest"] is None
    assert {pack["admitted"] for pack in result["packs"]} == {False}


def test_production_pins_are_named_together_and_overrides_stay_in_dry_runs(
    subject: Subject,
) -> None:
    """Name every input whose expected digest is not the pinned one, outside a dry run only."""
    with pytest.raises(
        StandardsAuditError, match="the Tier 0 profile, the standards registry other"
    ):
        audit_standards(_inputs(subject, dry_run=False))
    with pytest.raises(StandardsAuditError, match="standards registry, the evidence map other"):
        audit_standards(_inputs(subject, dry_run=False, claims=_claims(CLAIMS, bound=True)))
    pinned_map = _claims(CLAIMS, bound=True, evidence_map_sha256=PINNED_EVIDENCE_MAP_SHA256)
    with pytest.raises(StandardsAuditError, match="the standards registry other"):
        audit_standards(_inputs(subject, dry_run=False, claims=pinned_map))


def test_a_tier0_result_for_another_subject_than_the_tree_is_refused(subject: Subject) -> None:
    """Refuse a Tier 0 result that names another commit than the committed tree."""
    with pytest.raises(StandardsAuditError, match="name different subjects"):
        audit_standards(_inputs(subject, tier0=tier0_result_for("f" * 40)))


def test_an_unbound_claim_without_a_contradiction_still_says_it_is_unbound(
    subject: Subject,
) -> None:
    """Mark every claim of an unbound profile, not only the contradicted ones."""
    result = _audit(_inputs(subject, claims=_claims(CLAIMS, bound=False)))
    licensing = next(
        item for item in result["controls"] if item["control_id"] == "core/demo-licensing"
    )
    assert "profile-not-bound" in _codes(licensing)
