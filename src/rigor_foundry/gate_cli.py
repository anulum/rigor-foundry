# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that judges a repository
"""``rigor gate`` judges reviewed candidates and the audits of the repository's own tools."""

from __future__ import annotations

import argparse
from pathlib import Path

from .adapters import run_native_audits
from .cli_parsers import SubParsers
from .enforcement import evaluate_enforcement
from .git_trust_cli import add_git_trust_arguments, git_trust_policy
from .models import reviews_from_path
from .path_presence import entry_exists
from .render_output import json_document
from .rule_maturity import RuleMaturityReport
from .safe_output import write_new_output
from .scanner import scan_repository


def _gate_command(args: argparse.Namespace) -> int:
    """Evaluate the current report, review ledger, and native audits."""
    trust_policy = git_trust_policy(args)
    report = scan_repository(
        args.root,
        args.policy,
        git_trust_policy=trust_policy,
    )
    policy = report.policy
    repository = Path(report.repository_root)
    requested_mode = args.mode or policy.enforcement_mode
    ranks = {"observe": 0, "ratchet": 1, "zero": 2}
    if ranks[requested_mode] < ranks[policy.enforcement_mode]:
        raise ValueError("command-line mode cannot weaken repository enforcement")
    ledger_path = args.review or repository / policy.review_ledger
    if entry_exists(ledger_path):
        reviews = reviews_from_path(ledger_path)
    else:
        reviews = ()
    adapter_results = run_native_audits(
        repository,
        policy.native_audits,
        args.scope,
        trusted=args.allow_native_audits,
        git_trust_policy=trust_policy,
        expected_tracked_content_digest=report.tracked_content_digest,
    )
    maturity = RuleMaturityReport.from_path(args.maturity) if args.maturity is not None else None
    result = evaluate_enforcement(
        report,
        reviews,
        requested_mode,
        maturity=maturity,
        adapter_results=adapter_results,
    )
    output = json_document(result.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.output is None:
        print(output, end="")
    else:
        write_new_output(args.output, output)
    return 0 if result.passed else 1


def add_gate_command(subparsers: SubParsers) -> None:
    """Register the gate over a report and its reviews."""
    gate = subparsers.add_parser(
        "gate",
        help="Evaluate reviewed candidates and repository-native audits.",
    )
    gate.add_argument("--root", type=Path, required=True)
    gate.add_argument("--policy", type=Path)
    gate.add_argument("--review", type=Path)
    gate.add_argument(
        "--maturity",
        type=Path,
        help="Content-addressed per-rule maturity report required by ratchet and zero modes.",
    )
    gate.add_argument("--mode", choices=("observe", "ratchet", "zero"))
    gate.add_argument("--scope", choices=("staged", "full"), default="full")
    gate.add_argument(
        "--allow-native-audits",
        action="store_true",
        help="Consent to run declared commands in the read-only native sandbox.",
    )
    gate.add_argument("--output", type=Path)
    add_git_trust_arguments(gate)
    gate.set_defaults(handler=_gate_command)
