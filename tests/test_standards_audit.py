# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — standards audit tests, in process and through the CLI
"""Audit a commit against every registry control, fail closed, and bind every input by digest."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from signing_fixtures import trust_store
from standards_support import (
    DECISION_SHA256,
    DECISION_TEXT,
    DRY_RUN_VERSION,
    compile_pack,
    profile,
    registry_bytes,
    tier0_result,
)

from rigor_foundry.cli import main
from rigor_foundry.standards_applicability import parse_repository_profile
from rigor_foundry.standards_audit import (
    NO_SIGNER_BINDING,
    STANDARDS_RESULT_SCHEMA,
    StandardsAuditError,
    StandardsInputs,
    audit_standards,
)

_DATA = registry_bytes()
_DIGEST = hashlib.sha256(_DATA).hexdigest()
_STORE = trust_store("trusted-key")


def _inputs(
    *,
    tier0: dict[str, Any] | None = None,
    packs: Sequence[object] | None = None,
    profile_document: dict[str, Any] | None = None,
    with_profile: bool = True,
    dry_run: bool = True,
) -> StandardsInputs:
    """Return complete audit inputs for the demo repository over the test registry.

    The test registry is not the pinned one, so the audit is a dry run unless a test
    asks for the refusal of a production audit over it.
    """
    return StandardsInputs(
        tier0_result=tier0 or tier0_result(),
        tier0_result_sha256="1" * 64,
        registry_data=_DATA,
        registry_sha256=_DIGEST,
        packs=packs if packs is not None else [compile_pack("core"), compile_pack("domain")],
        profile=parse_repository_profile(profile_document or profile()) if with_profile else None,
        profile_sha256="2" * 64 if with_profile else None,
        trust_store=_STORE,
        decision_digests=frozenset(),
        dry_run=dry_run,
    )


def _audit(inputs: StandardsInputs) -> Any:
    """Return the result after a JSON round trip, which it must survive unchanged."""
    result = audit_standards(inputs)
    assert json.loads(json.dumps(result)) == result
    return json.loads(json.dumps(result))


def test_every_registry_control_is_check_with_its_reasons() -> None:
    """Cover every control and fail closed with the missing signing binding as the reason."""
    result = _audit(_inputs())
    assert result["schema_version"] == STANDARDS_RESULT_SCHEMA
    assert (result["repository"], result["commit_sha"], result["kind"]) == (
        "demo",
        "a" * 40,
        "flagship",
    )
    assert (result["verdict"], result["verdict_reason"], result["dry_run"]) == (
        "check",
        NO_SIGNER_BINDING,
        True,
    )
    controls = result["controls"]
    assert [item["control_id"] for item in controls] == [
        "core/market-law",
        "core/sbom-core",
        "core/signed-releases",
        "domain/audio-safety",
        "domain/future-crypto",
        "domain/site-access",
    ]
    assert {item["status"] for item in controls} == {"check"}
    assert all(item["reasons"][0].endswith("was admitted") for item in controls)
    assert all(item["reasons"][-1] == NO_SIGNER_BINDING for item in controls)
    assert result["applicability_counts"] == {"applicable": 4, "not-applicable": 2, "unknown": 0}
    assert [pack["admitted"] for pack in result["packs"]] == [True, True]
    assert [pack["source_digest"] for pack in result["packs"]] == [
        compile_pack("core")["source_digest"],
        compile_pack("domain")["source_digest"],
    ]
    assert result["inputs"]["trust_store_digest"] == _STORE.trust_store_digest


def test_a_missing_or_refused_pack_cannot_shrink_the_audit() -> None:
    """Keep every control of a pack that was refused or not supplied, and say why."""
    result = _audit(_inputs(packs=[compile_pack("core", key_id="other-key")]))
    assert len(result["controls"]) == 6
    reasons = {item["control_id"]: item["reasons"][0] for item in result["controls"]}
    assert reasons["core/sbom-core"] == "pack core was refused"
    assert reasons["domain/site-access"] == "pack domain was not supplied"
    supplied = {pack["pack_id"]: pack["supplied"] for pack in result["packs"]}
    assert supplied == {"core": True, "domain": False}


def test_without_a_profile_every_control_is_of_unknown_applicability() -> None:
    """Read no applicability from an absent profile and record no profile digest."""
    result = _audit(_inputs(with_profile=False))
    assert result["applicability_counts"] == {"applicable": 0, "not-applicable": 0, "unknown": 6}
    assert result["inputs"]["repository_profile_sha256"] is None


def test_a_dry_run_is_labelled_on_the_result() -> None:
    """Label a dry run so that no consumer can read it as a production result."""
    dry = [
        compile_pack(
            pack_id,
            version=DRY_RUN_VERSION,
            source_uri=f"urn:anulum:ordinantia:dry-run:standards:{pack_id}",
        )
        for pack_id in ("core", "domain")
    ]
    result = _audit(_inputs(packs=dry, dry_run=True))
    assert result["dry_run"] is True
    assert result["verdict"] == "check"
    assert all(pack["dry_run_pack"] and pack["admitted"] for pack in result["packs"])


@pytest.mark.parametrize(
    ("tier0", "message"),
    [
        (tier0_result(schema_version="rigor.other.v1"), "must be rigor.tier0.v1"),
        (tier0_result(repository=""), "names no repository"),
        (tier0_result(commit_sha=""), "unborn head"),
        (tier0_result(commit_sha="abc"), "no full commit"),
        (tier0_result(kind=None), "names no repository kind"),
    ],
)
def test_a_tier0_result_without_a_full_subject_is_refused(
    tier0: dict[str, Any], message: str
) -> None:
    """Refuse a Tier 0 result that does not name one repository commit."""
    with pytest.raises(StandardsAuditError, match=message):
        audit_standards(_inputs(tier0=tier0))


def test_a_profile_for_another_repository_or_a_repeated_pack_is_refused() -> None:
    """Refuse a profile of another repository and a pack identifier given twice."""
    with pytest.raises(StandardsAuditError, match="the repository profile is for other"):
        audit_standards(_inputs(profile_document=profile(repository="other")))
    with pytest.raises(StandardsAuditError, match="pack core was supplied twice"):
        audit_standards(_inputs(packs=[compile_pack("core"), compile_pack("core")]))


def _write(directory: Path, name: str, value: object) -> Path:
    """Write one JSON input file and return its path."""
    path = directory / name
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _command(directory: Path, *extra: str) -> list[str]:
    """Return a complete standards-audit command line over files in ``directory``."""
    registry = directory / "standards.json"
    registry.write_bytes(_DATA)
    decision = directory / "decision.md"
    decision.write_bytes(DECISION_TEXT)
    return [
        "standards-audit",
        "--tier0-result",
        str(_write(directory, "tier0.json", tier0_result())),
        "--registry",
        str(registry),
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
        str(decision),
        "--dry-run",
        *extra,
    ]


def _sha256(path: Path) -> str:
    """Return the SHA-256 of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_command_writes_a_result_bound_to_every_input(tmp_path: Path) -> None:
    """Write the result and name each input file by its SHA-256."""
    out = tmp_path / "standards.json.out"
    assert main([*_command(tmp_path), "--out", str(out)]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["inputs"] == {
        "tier0_result_sha256": _sha256(tmp_path / "tier0.json"),
        "registry_sha256": _DIGEST,
        "repository_profile_sha256": _sha256(tmp_path / "profile.json"),
        "trust_store_digest": _STORE.trust_store_digest,
        "owner_decision_sha256": [DECISION_SHA256],
    }
    assert [pack["signature_verified"] for pack in result["packs"]] == [True, True]


def test_the_command_prints_the_result_without_an_output_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Print the canonical result when no output file is named."""
    assert main(_command(tmp_path)) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "check"


def test_the_command_refuses_a_registry_that_is_not_pinned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse the test registry against the default pin."""
    command = _command(tmp_path)
    position = command.index("--registry-sha256")
    del command[position : position + 2]
    assert main(command) == 2
    assert "not the pinned" in capsys.readouterr().err


def test_the_command_refuses_a_tier0_result_that_is_not_an_object(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a Tier 0 result file that holds no JSON object."""
    command = _command(tmp_path)
    command[command.index("--tier0-result") + 1] = str(_write(tmp_path, "list.json", []))
    assert main(command) == 2
    assert "not a JSON object" in capsys.readouterr().err


def test_the_command_without_profile_or_trust_store_refuses_and_leaves_unknown(
    tmp_path: Path,
) -> None:
    """Refuse every pack without a trust store and leave applicability unknown without a profile."""
    command = _command(tmp_path)
    for option in ("--repository-profile", "--trust-store"):
        position = command.index(option)
        del command[position : position + 2]
    out = tmp_path / "open.json"
    assert main([*command, "--out", str(out)]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["applicability_counts"]["unknown"] == 6
    assert result["inputs"]["trust_store_digest"] is None
    assert [(pack["signature_verified"], pack["admitted"]) for pack in result["packs"]] == [
        (False, False),
        (False, False),
    ]
    assert {item["reasons"][0] for item in result["controls"]} == {
        "pack core was refused",
        "pack domain was refused",
    }


def test_a_production_audit_over_a_registry_other_than_the_pinned_one_is_refused() -> None:
    """Refuse a self-supplied registry pin outside a dry run, whatever the packs say."""
    with pytest.raises(StandardsAuditError, match="admitted only in a dry run"):
        audit_standards(_inputs(dry_run=False))


def test_the_command_refuses_a_self_pinned_smaller_registry_outside_a_dry_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a smaller registry with its own correct pin and stable, signed packs without --dry-run."""
    command = _command(tmp_path)
    command.remove("--dry-run")
    assert main(command) == 2
    assert "admitted only in a dry run" in capsys.readouterr().err
