# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — OSCAL CLI adapter tests
"""Verify the rigor oscal command exports candidate evidence without attestation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from signing_fixtures import trust_store
from test_control_assessment import ASSESSED_AT, review
from test_oscal_export import GENERATED_AT, _assessment, _lock

from rigor_foundry.cli import main
from rigor_foundry.compliance_maps import NON_CERTIFICATION_NOTICE, builtin_template
from rigor_foundry.control_assessment import ControlAssessment, EvidenceReference
from rigor_foundry.oscal_export import report_oscal


def _fixture(tmp_path: Path) -> tuple[Path, Path, str]:
    """Write lock and assessments JSON for the CLI and return paths + expected body."""
    lock, controls = _lock()
    assessments = tuple(_assessment(lock, control) for control in controls)
    expected = report_oscal(
        lock,
        assessments,
        builtin_template("iso-iec-27001-2022"),
        GENERATED_AT,
    )
    lock_path = tmp_path / "lock.json"
    assessments_path = tmp_path / "assessments.json"
    lock_path.write_text(json.dumps(lock.to_dict()), encoding="utf-8")
    assessments_path.write_text(
        json.dumps([item.to_dict() for item in assessments]),
        encoding="utf-8",
    )
    return lock_path, assessments_path, expected


def test_oscal_cli_stdout_matches_library_export(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI stdout equals the library export for the same sealed inputs."""
    lock_path, assessments_path, expected = _fixture(tmp_path)
    code = main(
        [
            "oscal",
            "--lock",
            str(lock_path),
            "--assessments",
            str(assessments_path),
            "--template",
            "iso-iec-27001-2022",
            "--generated-at",
            GENERATED_AT,
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert captured.out == expected
    document = json.loads(captured.out)
    metadata = document["assessment-results"]["metadata"]
    assert metadata["remarks"] == NON_CERTIFICATION_NOTICE


def test_oscal_cli_exclusive_output(tmp_path: Path) -> None:
    """CLI writes exclusive output matching the library export."""
    lock_path, assessments_path, expected = _fixture(tmp_path)
    output = tmp_path / "out.oscal.json"
    code = main(
        [
            "oscal",
            "--lock",
            str(lock_path),
            "--assessments",
            str(assessments_path),
            "--template",
            "iso-iec-27001-2022",
            "--generated-at",
            GENERATED_AT,
            "--output",
            str(output),
        ]
    )
    assert code == 0
    assert output.read_text(encoding="utf-8") == expected


def test_oscal_cli_rejects_bad_assessments_shape(tmp_path: Path) -> None:
    """A non-array assessments document fails closed with exit 2."""
    lock_path, _assessments_path, _expected = _fixture(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    code = main(
        [
            "oscal",
            "--lock",
            str(lock_path),
            "--assessments",
            str(bad),
            "--template",
            "iso-iec-27001-2022",
            "--generated-at",
            GENERATED_AT,
        ]
    )
    assert code == 2


def _reviewed(tmp_path: Path) -> tuple[list[str], tuple[Path, Path], str]:
    """Write two passed assessments, each reviewed with a key from a trust store of its own.

    Returns
    -------
    tuple[list[str], tuple[Path, Path], str]
        The command without its trust stores, the two stores, and the export of the library.
    """
    lock, controls = _lock()
    assessments = []
    for number, control in enumerate(controls, 1):
        run = EvidenceReference.build(
            evidence_id=f"scan-run-{number}",
            evidence_type="scan-report",
            adapter_id=lock.adapters[0].adapter_id,
            adapter_digest=lock.adapters[0].adapter_digest,
            artifact_digest="a" * 64,
            artifact_size=512,
            classification="internal",
            reference="sha256:a/scan-report.json",
            observed_at="2026-07-15T11:30:00Z",
            expires_at="2026-07-15T13:00:00Z",
        )
        key = f"reviewer-key-{number}"
        rationale = f"control {number} holds in every run"
        assessments.append(
            ControlAssessment.build(
                lock,
                control,
                status="pass",
                assessor="assessment-agent",
                assessed_at=ASSESSED_AT,
                evidence=(run,),
                reviews=(
                    review(lock, control, evidence_items=(run,), rationale=rationale, key_id=key),
                ),
                rationale=rationale,
                review_trust_store=trust_store(key),
            )
        )
    template = "iso-iec-27001-2022"
    expected = report_oscal(lock, tuple(assessments), builtin_template(template), GENERATED_AT)
    lock_path, records = tmp_path / "lock.json", tmp_path / "assessments.json"
    lock_path.write_text(json.dumps(lock.to_dict()), encoding="utf-8")
    records.write_text(json.dumps([item.to_dict() for item in assessments]), encoding="utf-8")
    stores = (tmp_path / "first.json", tmp_path / "second.json")
    for number, path in enumerate(stores, 1):
        store = trust_store(f"reviewer-key-{number}")
        path.write_text(json.dumps(store.to_dict()), encoding="utf-8")
    command = ["oscal", "--lock", str(lock_path), "--assessments", str(records)]
    return [*command, "--template", template, "--generated-at", GENERATED_AT], stores, expected


def test_oscal_cli_exports_a_passed_assessment_with_the_keys_of_its_reviewers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each assessment is verified with the trust store that it names, in any order."""
    command, (first, second), expected = _reviewed(tmp_path)
    stores = ["--review-trust-store", str(second), "--review-trust-store", str(first)]
    assert main([*command, *stores]) == 0
    assert capsys.readouterr().out == expected
    assert '"value": "pass"' in expected


def test_oscal_cli_names_the_missing_trust_store(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the keys of its reviewers a passed assessment is no evidence."""
    command, (first, _second), _expected = _reviewed(tmp_path)
    for stores in ([], ["--review-trust-store", str(first)]):
        assert main([*command, *stores]) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "name its file with --review-trust-store" in captured.err


def test_oscal_cli_takes_unreviewed_assessments_beside_a_trust_store(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An assessment that names no trust store is read as before when one is given."""
    lock_path, records, expected = _fixture(tmp_path)
    store = tmp_path / "store.json"
    store.write_text(json.dumps(trust_store("reviewer-key-1").to_dict()), encoding="utf-8")
    command = ["oscal", "--lock", str(lock_path), "--assessments", str(records)]
    command += ["--template", "iso-iec-27001-2022", "--generated-at", GENERATED_AT]
    assert main([*command, "--review-trust-store", str(store)]) == 0
    assert capsys.readouterr().out == expected


@pytest.mark.parametrize("named", [7, ["a" * 64], {"digest": "a" * 64}])
def test_oscal_cli_refuses_a_trust_store_name_that_is_no_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], named: object
) -> None:
    """The name of the trust store is a digest or nothing."""
    lock_path, records, _expected = _fixture(tmp_path)
    changed = json.loads(records.read_text(encoding="utf-8"))
    changed[0]["review_trust_store_digest"] = named
    records.write_text(json.dumps(changed), encoding="utf-8")
    command = ["oscal", "--lock", str(lock_path), "--assessments", str(records)]
    command += ["--template", "iso-iec-27001-2022", "--generated-at", GENERATED_AT]
    assert main(command) == 2
    assert "trust-store digest does not match" in capsys.readouterr().err
