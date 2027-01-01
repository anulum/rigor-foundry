# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — commands of the command line and the modules that add them
"""Every command with its one-line help and the function that adds it to a parser.

A module of a command is imported when its function runs, so a caller who wants one command
waits for what that command needs and for nothing else.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .cli_parsers import SubParsers


@dataclass(frozen=True)
class CommandGroup:
    """Commands that one module adds together.

    Attributes
    ----------
    add : Callable[[SubParsers], None]
        Imports the module and adds the complete commands.
    summaries : Mapping[str, str]
        The name of each command and the line that ``rigor --help`` shows for it, in the order
        in which ``add`` adds them.
    """

    add: Callable[[SubParsers], None]
    summaries: Mapping[str, str]


def _bootstrap(subparsers: SubParsers) -> None:
    from .bootstrap_cli import add_bootstrap_command

    add_bootstrap_command(subparsers)


def _scan(subparsers: SubParsers) -> None:
    from .scan_cli import add_scan_commands

    add_scan_commands(subparsers)


def _review(subparsers: SubParsers) -> None:
    from .review_cli import add_review_commands

    add_review_commands(subparsers)


def _promotion(subparsers: SubParsers) -> None:
    from .promotion_cli import add_promote_command

    add_promote_command(subparsers)


def _gate(subparsers: SubParsers) -> None:
    from .gate_cli import add_gate_command

    add_gate_command(subparsers)


def _rule_maturity(subparsers: SubParsers) -> None:
    from .rule_maturity_cli import add_maturity_command

    add_maturity_command(subparsers)


def _campaign(subparsers: SubParsers) -> None:
    from .campaign_cli import add_campaign_commands

    add_campaign_commands(subparsers)


def _coverage_residuals(subparsers: SubParsers) -> None:
    from .coverage_residuals_cli import add_residuals_command

    add_residuals_command(subparsers)


def _stable_contract(subparsers: SubParsers) -> None:
    from .stable_contract_cli import add_contract_command

    add_contract_command(subparsers)


def _source_provenance(subparsers: SubParsers) -> None:
    from .source_provenance_cli import add_source_provenance_commands

    add_source_provenance_commands(subparsers)


def _provenance_scan(subparsers: SubParsers) -> None:
    from .provenance_scan_cli import add_provenance_scan_command

    add_provenance_scan_command(subparsers)


def _policy_check(subparsers: SubParsers) -> None:
    from .policy_check_cli import add_policy_check_command

    add_policy_check_command(subparsers)


def _oscal(subparsers: SubParsers) -> None:
    from .oscal_cli import add_oscal_commands

    add_oscal_commands(subparsers)


def _report_diff(subparsers: SubParsers) -> None:
    from .report_diff_cli import add_report_diff_command

    add_report_diff_command(subparsers)


def _offline_verification(subparsers: SubParsers) -> None:
    from .offline_verification_cli import add_offline_verify_command

    add_offline_verify_command(subparsers)


def _cra(subparsers: SubParsers) -> None:
    from .cra_cli import add_cra_commands

    add_cra_commands(subparsers)


def _plan_admission(subparsers: SubParsers) -> None:
    from .plan_admission_cli import add_plan_admission_command

    add_plan_admission_command(subparsers)


def _attempt_judge(subparsers: SubParsers) -> None:
    from .attempt_judge_cli import add_attempt_judge_command

    add_attempt_judge_command(subparsers)


def _conformance_signing(subparsers: SubParsers) -> None:
    from .conformance_signing_cli import add_conformance_sign_command

    add_conformance_sign_command(subparsers)


def _project_profile(subparsers: SubParsers) -> None:
    from .project_profile_cli import add_project_profile_seal_command

    add_project_profile_seal_command(subparsers)


def _profile_lock(subparsers: SubParsers) -> None:
    from .profile_lock_cli import add_profile_lock_command

    add_profile_lock_command(subparsers)


def _adapter_statement(subparsers: SubParsers) -> None:
    from .adapter_statement_cli import add_adapter_commands

    add_adapter_commands(subparsers)


def _release_export(subparsers: SubParsers) -> None:
    from .release_export_cli import add_release_export_command

    add_release_export_command(subparsers)


def _release_stage(subparsers: SubParsers) -> None:
    from .release_stage_cli import add_release_stage_command

    add_release_stage_command(subparsers)


def _release_commit(subparsers: SubParsers) -> None:
    from .release_commit_cli import add_release_commit_command

    add_release_commit_command(subparsers)


def _adopter_doctor(subparsers: SubParsers) -> None:
    from .adopter_doctor_cli import add_doctor_command
    from .git_trust_cli import add_git_trust_arguments, git_trust_policy

    add_doctor_command(subparsers, add_git_trust_arguments, git_trust_policy)


def _tier0_audit(subparsers: SubParsers) -> None:
    from .git_trust_cli import add_git_trust_arguments, git_trust_policy
    from .tier0_audit_cli import add_tier0_audit_command

    add_tier0_audit_command(subparsers, add_git_trust_arguments, git_trust_policy)


def _standards_audit(subparsers: SubParsers) -> None:
    from .git_trust_cli import add_git_trust_arguments, git_trust_policy
    from .standards_audit_cli import add_standards_audit_command

    add_standards_audit_command(subparsers, add_git_trust_arguments, git_trust_policy)


def _sarif_import(subparsers: SubParsers) -> None:
    from .git_trust_cli import add_git_trust_arguments, git_trust_policy
    from .sarif_import_cli import add_import_sarif_command

    add_import_sarif_command(subparsers, add_git_trust_arguments, git_trust_policy)


def _lockfile_integrity(subparsers: SubParsers) -> None:
    from .git_trust_cli import add_git_trust_arguments, git_trust_policy
    from .lockfile_integrity_cli import add_lockfile_integrity_command

    add_lockfile_integrity_command(subparsers, add_git_trust_arguments, git_trust_policy)


COMMAND_GROUPS: Final = (
    CommandGroup(
        _bootstrap,
        {
            "bootstrap": "Create an explicit policy and ignored canonical TODO without overwrite.",
        },
    ),
    CommandGroup(
        _scan,
        {
            "scan": "Emit read-only static audit candidates.",
            "scan-revision": "Audit one exact local Git commit.",
        },
    ),
    CommandGroup(
        _review,
        {
            "review-template": "Create needs-evidence review records for a report.",
            "validate-review": "Validate evidence decisions against a report.",
            "sarif": "Export candidates and optional review verdicts as deterministic SARIF 2.1.0.",
        },
    ),
    CommandGroup(
        _promotion,
        {
            "promote": "Preview or append one current verified finding to a canonical TODO.",
        },
    ),
    CommandGroup(
        _gate,
        {
            "gate": "Evaluate reviewed candidates and repository-native audits.",
        },
    ),
    CommandGroup(
        _rule_maturity,
        {
            "maturity-evaluate": "Derive probation or active rule status from adjudicated review cases.",
        },
    ),
    CommandGroup(
        _campaign,
        {
            "campaign-create": "Freeze one internal input contract for independent audit agents.",
            "campaign-run": "Execute and attest one independent campaign run.",
            "campaign-compare": "Compare campaign runs and reviews for diligence and divergence.",
        },
    ),
    CommandGroup(
        _coverage_residuals,
        {
            "residuals-check": "Validate expiring classified coverage residuals.",
        },
    ),
    CommandGroup(
        _stable_contract,
        {
            "contract": "Print the digest-bound 1.0 Python, CLI, and schema compatibility contract.",
        },
    ),
    CommandGroup(
        _source_provenance,
        {
            "source-capture": "Record retained HTTPS response bytes and acquisition metadata.",
            "source-verify": "Verify one external claim against retained captured bytes offline.",
        },
    ),
    CommandGroup(
        _provenance_scan,
        {
            "scan-provenance": "Scan with retained distribution provenance.",
        },
    ),
    CommandGroup(
        _policy_check,
        {
            "policy-check": "Diagnose repository policy fields and scoped declarations.",
        },
    ),
    CommandGroup(
        _oscal,
        {
            "oscal": "Export sealed lock assessments as candidate OSCAL 1.1.3 JSON (triage only; not a certification).",
        },
    ),
    CommandGroup(
        _report_diff,
        {
            "report-diff": "Compare two exact audit reports without inferring correctness or chronology.",
        },
    ),
    CommandGroup(
        _offline_verification,
        {
            "verify": "Verify signed evidence, key lifecycle, freshness, and alias collapse offline.",
        },
    ),
    CommandGroup(
        _cra,
        {
            "cra-bootstrap": "Create fresh ignored offline CRA state and a product registration.",
            "vuln-register": "Append a vulnerability or severe-incident evidence revision.",
            "vuln-timeline": "Print one verified CRA timeline.",
            "cra-draft": "Prepare an offline stage payload pair.",
            "cra-receipt": "Bind operator-declared submission evidence; never contact an authority.",
            "cra-skip": "Record that an earlier receipt already provided a later stage's information.",
            "user-notice": "Prepare an offline Article 14(8) user-notice payload pair.",
            "advisory-draft": "Record a prepare-only fixed-vulnerability advisory draft.",
            "advisory-publish": "Bind operator-declared advisory publication evidence without publishing.",
            "advisory-delay": "Bind operator-declared justified-delay evidence without a legal verdict.",
            "cra-status": "Print aggregate offline CRA status.",
            "sbom-import": "Import a bounded SBOM into offline content-addressed CRA evidence.",
            "sbom-status": "Record exact Git drift from the latest imported component inventory.",
            "cra-pack": "Emit the fixed CRA StandardPack signed by an operator-supplied Ed25519 key.",
        },
    ),
    CommandGroup(
        _plan_admission,
        {
            "plan-admission": "Check the findings and base definitions of a plan change set and sign its admission with the operator's rigor_gate Ed25519 and ML-DSA-65 keys.",
        },
    ),
    CommandGroup(
        _attempt_judge,
        {
            "attempt-judge": "Judge one attempt of an operation from the hub's signed evidence bundle and sign the statement with the operator's rigor_gate Ed25519 and ML-DSA-65 keys.",
        },
    ),
    CommandGroup(
        _conformance_signing,
        {
            "conformance-sign": "Sign the conformance statement of a staged release with the operator's rigor_gate Ed25519 and ML-DSA-65 keys; the release host decides whether it trusts them.",
        },
    ),
    CommandGroup(
        _project_profile,
        {
            "project-profile-seal": "Compute the digests of a project profile that was written without them.",
        },
    ),
    CommandGroup(
        _profile_lock,
        {
            "profile-lock": "Resolve the profile lock of a repository from its project profile, its standards profile, the registry and the signed packs.",
        },
    ),
    CommandGroup(
        _adapter_statement,
        {
            "adapter-statement": "State the files, rules, command and environment of one gate tool's run.",
            "adapter-locks": "Measure the gate tools' runs again and lock the statements that hold.",
        },
    ),
    CommandGroup(
        _release_export,
        {
            "release-export": "Rehearse release claims and check completion receipts against one commit.",
        },
    ),
    CommandGroup(
        _release_stage,
        {
            "release-stage": "Stage the six release documents of one commit for review and signing.",
        },
    ),
    CommandGroup(
        _release_commit,
        {
            "release-commit": "Check that a release commit adds only its documents to the audited commit.",
        },
    ),
    CommandGroup(
        _adopter_doctor,
        {
            "doctor": "Check repository and runtime prerequisites for an audit.",
        },
    ),
    CommandGroup(
        _tier0_audit,
        {
            "tier0-audit": "Audit one repository against the pinned repository profile; mirror and PyPI facts come from a captured snapshot, never from the network.",
        },
    ),
    CommandGroup(
        _standards_audit,
        {
            "standards-audit": "Audit one repository commit against the StandardPacks of the pinned standards registry and the standards it claims, with the result of the repository profile computed in the same run; no control passes without a pack-signing binding.",
        },
    ),
    CommandGroup(
        _sarif_import,
        {
            "import-sarif": "Import a producer's SARIF as unreviewed anchored candidates.",
            "verify-import": "Verify an executed import report against its binding record.",
        },
    ),
    CommandGroup(
        _lockfile_integrity,
        {
            "lockfile-integrity": "Classify every tracked lockfile entry's integrity pin (provisional).",
        },
    ),
)
"""The groups in the order of ``rigor --help``."""

COMMANDS: Final = MappingProxyType(
    {name: group for group in COMMAND_GROUPS for name in group.summaries}
)
"""The group of each command, in the same order."""
