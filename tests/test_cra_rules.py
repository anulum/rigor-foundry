# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — CRA probation rule integration tests
"""Exercise CR001–CR006 through real Git, ignored storage, scanner, and CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository
from syscall_stop import StopRule, run_stopped

from rigor_foundry import scan_repository
from rigor_foundry.campaign_identity import InferenceIdentity
from rigor_foundry.campaign_store import load_runs
from rigor_foundry.campaign_workflow import create_campaign, execute_campaign
from rigor_foundry.cli import main
from rigor_foundry.cra_models import ProductRegistration
from rigor_foundry.cra_policy import CraPolicy
from rigor_foundry.cra_store import CraRepository

NOW = "2026-07-20T10:00:00Z"


def cyclonedx() -> bytes:
    """Return one bounded top-level CycloneDX fixture."""
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [{"type": "application", "name": "widget", "version": "1.0"}],
        },
        sort_keys=True,
    ).encode()


def activate(repository: GitRepository, *, contact: bool = True) -> None:
    """Commit one explicit required CRA policy and tracked CVD policy."""
    policy = CraPolicy.build(
        applicability="required",
        rationale="Manufacturer-declared CRA audit scope for the widget.",
        product_key="widget",
        disclosure_policy_path="SECURITY.md",
        state_evidence_id="cra-state",
    )
    repository.write_text(
        "SECURITY.md",
        "# Vulnerability disclosure\n\nContact security@example.invalid.\n"
        if contact
        else "# Vulnerability disclosure\n\nUse the private reporting channel.\n",
    )
    repository.write_text("src/widget.py", "VALUE = 1\n")
    repository.write_policy(
        ignored_inventory=[
            {
                "evidence_id": "cra-state",
                "path": ".rigor/cra",
                "capture": "directory-sha256",
            }
        ],
        cra=policy.to_dict(),
    )
    repository.commit()


def bootstrap(
    repository: GitRepository,
    *,
    support_months: int = 60,
    expected_use_months: int | None = None,
) -> None:
    """Create ignored CRA state through the public command boundary."""
    argv = [
        "cra-bootstrap",
        "--root",
        str(repository.root),
        "--product-key",
        "widget",
        "--product-name",
        "Widget",
        "--manufacturer-name",
        "Manufacturer",
        "--main-establishment-ms",
        "SK",
        "--establishment-basis",
        "decisions",
        "--csirt-endpoint-id",
        "CSIRT-SK",
        "--user-notice-channel",
        "security-page",
        "--support-period-months",
        str(support_months),
        "--registered-at",
        NOW,
    ]
    if expected_use_months is not None:
        argv.extend(
            (
                "--expected-use-months",
                str(expected_use_months),
                "--expected-use-evidence-ref",
                "evidence/expected-use.json",
            )
        )
    assert main(argv) == 0


def rule_ids(repository: GitRepository) -> tuple[str, ...]:
    """Return only CRA rule identifiers from one real repository scan."""
    return tuple(
        item.rule_id
        for item in scan_repository(repository.root).candidates
        if item.rule_id.startswith("CR")
    )


def register_fixed_event(repository: GitRepository) -> None:
    """Register one fix-available vulnerability with all clocks started."""
    repository.write_text("SECURITY/ADV-1.md", "# Fixed vulnerability advisory\n")
    assert (
        main(
            [
                "vuln-register",
                "EVENT-1",
                "--root",
                str(repository.root),
                "--product-key",
                "widget",
                "--track",
                "vulnerability",
                "--aware-at",
                NOW,
                "--aware-evidence",
                "evidence/aware.json",
                "--exploitation-evidence",
                "evidence/exploitation.json",
                "--status",
                "fix-available",
                "--corrective-measure-available-at",
                NOW,
                "--recorded-at",
                NOW,
            ]
        )
        == 0
    )


def test_absent_or_not_applicable_policy_is_fully_inert(tmp_path: Path) -> None:
    """No CRA scope means no state reads and no CR candidates."""
    legacy = GitRepository.create(tmp_path / "legacy")
    legacy.write_policy()
    legacy.write_text("src/widget.py", "VALUE = 1\n")
    legacy.commit()
    assert rule_ids(legacy) == ()

    inactive = GitRepository.create(tmp_path / "inactive")
    policy = CraPolicy.build(
        applicability="not-applicable",
        rationale="No in-scope product is declared.",
        product_key=None,
        disclosure_policy_path=None,
        state_evidence_id=None,
    )
    inactive.write_policy(cra=policy.to_dict())
    inactive.write_text("src/widget.py", "VALUE = 1\n")
    inactive.commit()
    assert rule_ids(inactive) == ()


def test_cr001_cr002_and_missing_state_are_explicit_candidates(tmp_path: Path) -> None:
    """Tracked policy/contact and unavailable state signals remain non-verdict candidates."""
    missing_state = GitRepository.create(tmp_path / "missing-state")
    activate(missing_state, contact=False)
    assert rule_ids(missing_state) == (
        "CR002-missing-security-contact",
        "CR004-untracked-reporting-timeline",
    )

    missing_policy = GitRepository.create(tmp_path / "missing-policy")
    activate(missing_policy)
    bootstrap(missing_policy)
    missing_policy.git_command("rm", "SECURITY.md")
    missing_policy.commit("remove disclosure policy")
    assert rule_ids(missing_policy) == ("CR001-missing-disclosure-policy",)


def test_cr003_and_cr005_use_exact_registration_and_repository_bindings(tmp_path: Path) -> None:
    """Short support and stale imported inventory signals use exact evidence digests."""
    repository = GitRepository.create(tmp_path / "repository")
    activate(repository)
    bootstrap(repository, support_months=36)
    sbom = repository.write_bytes("sbom-input.json", cyclonedx())
    assert (
        main(
            [
                "sbom-import",
                "--root",
                str(repository.root),
                "--product-key",
                "widget",
                "--file",
                str(sbom),
                "--format",
                "cyclonedx-1.5",
                "--source-tool",
                "fixture@1.0",
                "--source-evidence",
                "evidence/tool.json",
                "--coverage",
                "top-level-only",
                "--captured-at",
                NOW,
            ]
        )
        == 0
    )
    assert rule_ids(repository) == ("CR005-support-period-too-short",)
    repository.write_text("src/widget.py", "VALUE = 2\n")
    repository.commit("change tracked product")
    assert rule_ids(repository) == (
        "CR003-stale-component-inventory",
        "CR005-support-period-too-short",
    )

    justified = GitRepository.create(tmp_path / "justified")
    activate(justified)
    bootstrap(justified, support_months=36, expected_use_months=24)
    assert rule_ids(justified) == ()


def test_cr004_cr006_and_advisory_lifecycle_share_campaign_candidates(tmp_path: Path) -> None:
    """Started clocks and fixed status are report candidates; advisory evidence closes CR006."""
    repository = GitRepository.create(tmp_path / "repository")
    activate(repository)
    bootstrap(repository)
    register_fixed_event(repository)
    assert rule_ids(repository).count("CR004-untracked-reporting-timeline") == 3
    assert rule_ids(repository)[-1] == "CR006-fixed-vuln-without-advisory"

    assert (
        main(
            [
                "advisory-draft",
                "EVENT-1",
                "--root",
                str(repository.root),
                "--security-update-ref",
                "release/v1.2.3",
                "--advisory-path",
                "SECURITY/ADV-1.md",
                "--drafted-at",
                NOW,
            ]
        )
        == 0
    )
    assert "CR006-fixed-vuln-without-advisory" in rule_ids(repository)
    delay_evidence = repository.write_text(
        "delay-evidence.txt",
        "Operator-retained coordinated disclosure evidence.\n",
    )
    outside_evidence = tmp_path / "outside-delay-evidence.txt"
    outside_evidence.write_text("outside repository\n", encoding="utf-8")
    assert (
        main(
            [
                "advisory-delay",
                "EVENT-1",
                "--root",
                str(repository.root),
                "--reason",
                "Coordinated disclosure review remains open.",
                "--review-at",
                "2026-07-27T10:00:00Z",
                "--evidence",
                str(outside_evidence),
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "advisory-delay",
                "EVENT-1",
                "--root",
                str(repository.root),
                "--reason",
                "Coordinated disclosure review remains open.",
                "--review-at",
                "2026-07-27T10:00:00Z",
                "--evidence",
                str(delay_evidence),
            ]
        )
        == 0
    )
    delayed = CraRepository.open(repository.root).advisory("EVENT-1")
    assert delayed is not None
    assert delayed.delay_evidence_path == "delay-evidence.txt"
    assert "CR006-fixed-vuln-without-advisory" not in rule_ids(repository)
    publication_evidence = repository.write_text(
        "publication-evidence.txt",
        "Operator-retained public advisory observation.\n",
    )
    assert (
        main(
            [
                "advisory-publish",
                "EVENT-1",
                "--root",
                str(repository.root),
                "--published-at",
                "2026-07-28T10:00:00Z",
                "--evidence",
                str(publication_evidence),
            ]
        )
        == 0
    )
    assert "CR006-fixed-vuln-without-advisory" not in rule_ids(repository)
    report = scan_repository(repository.root)
    assert report.rule_pack_version == "rigor-foundry/1.34.0"
    assert all(item.candidate_id for item in report.candidates if item.rule_id.startswith("CR"))

    campaign_path, campaign = create_campaign(
        repository.root,
        Path("rigor-foundry-policy.json"),
        audit_root=Path(".rigor/audits"),
        project="CRA-WIDGET",
        campaign_id="cra-probation",
        actor="coordinator/one",
        expected_runs=1,
    )
    execute_campaign(
        campaign_path,
        run_id="reviewer-one",
        agent_identity="CRA-WIDGET/reviewer-one",
        session_identity="terminal/reviewer-one",
        inference_identity=InferenceIdentity.build(
            provider="provider.example",
            model="review-model-v1",
            model_family="review-model",
            operator="operator-one",
        ),
    )
    campaign_report = load_runs(campaign_path)[0].report
    assert campaign.ignored_inventory_digest == report.ignored_inventory_digest
    assert any(item.rule_id.startswith("CR") for item in campaign_report.candidates)
    delay_evidence.write_text("Mutated delay evidence.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="delay evidence digest"):
        scan_repository(repository.root)
    delay_evidence.write_text(
        "Operator-retained coordinated disclosure evidence.\n",
        encoding="utf-8",
    )
    publication_evidence.write_text("Mutated publication evidence.\n", encoding="utf-8")
    with pytest.raises(ValueError, match="publication evidence digest"):
        scan_repository(repository.root)
    publication_evidence.write_text(
        "Operator-retained public advisory observation.\n",
        encoding="utf-8",
    )
    repository.write_text("SECURITY/ADV-1.md", "# Mutated advisory bytes\n")
    with pytest.raises(ValueError, match="advisory digest"):
        scan_repository(repository.root)


# Scans the repository and prints the refusal, or that the scan completed.
_SCAN_REPORTING_REFUSAL = """
import sys
from pathlib import Path

from rigor_foundry import scan_repository

try:
    scan_repository(Path(sys.argv[1]))
    print("scanned")
except RuntimeError as exc:
    print(exc)
"""


def test_scan_rejects_cra_state_change_between_inventory_and_locked_replay(
    tmp_path: Path,
) -> None:
    """A real state mutation after the first digest cannot yield a mixed CRA report.

    The scan runs in a child under strace, held on leaving its ``openat`` of
    the CRA lock, before it takes the lock and replays the state; the test
    rewrites a real file of the CRA state.
    """
    repository = GitRepository.create(tmp_path / "repository")
    activate(repository)
    bootstrap(repository)
    changing = repository.write_text(".rigor/cra/operator-note.txt", "before\n")

    def change_state() -> None:
        changing.write_text("after\n", encoding="utf-8")

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_REPORTING_REFUSAL, str(repository.root)],
        StopRule("openat", repository.root / ".rigor/cra/.lock"),
        change_state,
    )
    assert completed.returncode == 0, completed.stderr
    assert "CRA state changed" in completed.stdout.splitlines()[-1]


def test_scan_rejects_tracked_change_between_inventory_and_cra_replay(
    tmp_path: Path,
) -> None:
    """A tracked mutation during locked CRA replay cannot produce a mixed report.

    The scan runs in a child under strace, held on leaving its ``openat`` of
    the CRA lock, before it takes the lock and replays the state; the test
    rewrites the real tracked disclosure file.
    """
    repository = GitRepository.create(tmp_path / "repository")
    activate(repository)
    bootstrap(repository)
    disclosure = repository.root / "SECURITY.md"

    def change_disclosure() -> None:
        disclosure.write_text(
            "# Vulnerability disclosure\n\nContact changed@example.invalid.\n",
            encoding="utf-8",
        )

    completed = run_stopped(
        [sys.executable, "-c", _SCAN_REPORTING_REFUSAL, str(repository.root)],
        StopRule("openat", repository.root / ".rigor/cra/.lock"),
        change_disclosure,
    )
    assert completed.returncode == 0, completed.stderr
    assert "tracked repository state changed" in completed.stdout.splitlines()[-1]


def run_event(repository: GitRepository, command: str, event: str, *options: str) -> None:
    """Run one public CRA command for an event and require that it succeeds."""
    assert main([command, event, "--root", str(repository.root), *options]) == 0


def register_second_product(repository: GitRepository) -> None:
    """Store the registration of a second product beside that of the audited one."""
    store = CraRepository.open(repository.root)
    second = ProductRegistration.build(
        product_key="other",
        product_name="Other",
        manufacturer_name="Manufacturer",
        main_establishment_ms="SK",
        establishment_basis="decisions",
        csirt_endpoint_id="CSIRT-SK",
        user_notice_channel="security-page",
        support_period_months=60,
        expected_use_months=None,
        expected_use_evidence_ref=None,
        registered_at=NOW,
    )
    directory = store.storage_root / "registrations" / "other"
    directory.mkdir(mode=0o700)
    path = directory / f"{second.registration_digest}.json"
    path.write_text(second.to_json(), encoding="utf-8")
    assert [item.product_key for item in store.registrations()] == ["other", "widget"]


def register_incident(repository: GitRepository, event: str, product: str, *options: str) -> None:
    """Register one severe incident of a product through the public command."""
    run_event(
        repository,
        "vuln-register",
        event,
        *("--product-key", product, "--track", "incident", "--aware-at", NOW),
        *("--aware-evidence", "evidence/aware.json", "--severe-prong", "data-or-functions"),
        *("--severe-evidence", "evidence/severe.json", "--suspected-cause", "unknown"),
        *("--recorded-at", NOW, *options),
    )


def submit_stage(repository: GitRepository, event: str, stage: str) -> str:
    """Draft one stage, bind its submission evidence and return the digest of the receipt."""
    run_event(repository, "cra-draft", event, "--stage", stage, "--generated-at", NOW)
    draft = CraRepository.open(repository.root).event_state(event).drafts[-1]
    evidence = repository.write_text("submission-evidence.txt", "operator supplied evidence\n")
    run_event(
        repository,
        "cra-receipt",
        event,
        *("--stage", stage, "--draft-digest", draft.draft_digest, "--submitted-at", NOW),
        *("--platform-ref", "operator-reference", "--csirt-endpoint-id", "CSIRT-SK"),
        *("--evidence", str(evidence), "--bound-at", NOW),
    )
    return CraRepository.open(repository.root).event_state(event).receipts[-1].receipt_digest


def test_timeline_rule_branches_preserve_product_stage_and_track_boundaries(
    tmp_path: Path,
) -> None:
    """The audit of a product names the started and uncovered stages of its own incidents."""
    repository = GitRepository.create(tmp_path / "repository")
    activate(repository)
    bootstrap(repository)
    register_second_product(repository)
    register_incident(repository, "OTHER-1", "other")
    register_incident(repository, "EVENT-UNREPORTED", "widget")
    register_incident(
        repository,
        "EVENT-NOTIFIED",
        "widget",
        *("--intermediate-requested-at", NOW, "--intermediate-due-at", "2026-07-21T10:00:00Z"),
        *("--intermediate-evidence", "evidence/request.json"),
    )
    submit_stage(repository, "EVENT-NOTIFIED", "notification")
    register_incident(repository, "EVENT-SKIPPED", "widget")
    receipt = submit_stage(repository, "EVENT-SKIPPED", "early-warning")
    run_event(
        repository,
        "cra-skip",
        "EVENT-SKIPPED",
        *("--stage", "notification", "--provided-in-stage", "early-warning"),
        *("--provided-in-receipt-digest", receipt, "--reason", "already provided"),
        *("--evidence-ref", "evidence/operator-decision.json", "--skipped-at", NOW),
    )
    assert {
        item.symbol
        for item in scan_repository(repository.root).candidates
        if item.rule_id == "CR004-untracked-reporting-timeline"
    } == {
        "EVENT-UNREPORTED:early-warning",
        "EVENT-UNREPORTED:notification",
        "EVENT-NOTIFIED:early-warning",
        "EVENT-NOTIFIED:final-report",
        "EVENT-NOTIFIED:intermediate",
        "EVENT-SKIPPED:final-report",
    }
    run_event(
        repository, "cra-draft", "EVENT-NOTIFIED", "--stage", "final-report", "--generated-at", NOW
    )
    assert "EVENT-NOTIFIED:final-report" not in {
        item.symbol for item in scan_repository(repository.root).candidates
    }


def test_corrupt_component_inventory_never_degrades_to_absence(tmp_path: Path) -> None:
    """Only the exact no-inventory state is tolerated; all corruption fails closed.

    A real inventory record that is not JSON sits in the product's
    component-evidence directory, so the store cannot verify it and the scan
    refuses instead of reporting that no inventory exists.
    """
    repository = GitRepository.create(tmp_path / "repository")
    activate(repository)
    bootstrap(repository)
    records = repository.root / ".rigor/cra/inventories/widget"
    records.mkdir(mode=0o700, parents=True)
    (records / "corrupt.json").write_bytes(b"{")
    (records / "corrupt.json").chmod(0o600)
    with pytest.raises(ValueError, match="CRA component-evidence record is not valid JSON"):
        scan_repository(repository.root)
