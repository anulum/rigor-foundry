# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — commands of an audit campaign
"""Freeze the input of several independent audits, run them and compare the runs."""

from __future__ import annotations

import argparse
from pathlib import Path

from .campaign_identity import InferenceIdentity
from .campaign_workflow import compare_campaign_runs, create_campaign, execute_campaign
from .cli_parsers import SubParsers
from .git_trust_cli import add_git_trust_arguments, git_trust_policy
from .render_output import display_text


def _campaign_create_command(args: argparse.Namespace) -> int:
    """Freeze one exact audit input contract for independent agents."""
    path, campaign = create_campaign(
        args.root,
        args.policy,
        audit_root=args.audit_root,
        project=args.project,
        campaign_id=args.campaign_id,
        actor=args.actor,
        expected_runs=args.expected_runs,
        purpose=args.purpose,
        required_model_witnesses=args.required_model_witnesses,
        git_trust_policy=git_trust_policy(args),
    )
    print(f"created audit campaign {campaign.contract_digest} at {display_text(str(path))}")
    return 0


def _campaign_run_command(args: argparse.Namespace) -> int:
    """Execute and attest one independent full-scope audit run."""
    path, attestation = execute_campaign(
        args.campaign,
        run_id=args.run_id,
        agent_identity=args.agent,
        session_identity=args.session,
        inference_identity=InferenceIdentity.build(
            provider=args.provider,
            model=args.model,
            model_family=args.model_family,
            operator=args.operator,
        ),
        trusted_native_audits=args.allow_native_audits,
        git_trust_policy=git_trust_policy(args),
    )
    print(f"stored audit run {attestation.attestation_digest} at {display_text(str(path))}")
    return 1 if attestation.limitations or attestation.omitted_domains else 0


def _campaign_compare_command(args: argparse.Namespace) -> int:
    """Persist one independent-run convergence and diligence comparison."""
    path, comparison = compare_campaign_runs(
        args.campaign,
        comparison_id=args.comparison_id,
        actor=args.actor,
        git_trust_policy=git_trust_policy(args),
    )
    print(f"stored audit comparison {comparison.comparison_digest} at {display_text(str(path))}")
    return 1 if comparison.unresolved else 0


def add_campaign_commands(subparsers: SubParsers) -> None:
    """Register the three steps of a campaign."""
    campaign_create = subparsers.add_parser(
        "campaign-create",
        help="Freeze one internal input contract for independent audit agents.",
    )
    campaign_create.add_argument("--root", type=Path, required=True)
    campaign_create.add_argument("--policy", type=Path, required=True)
    campaign_create.add_argument(
        "--audit-root",
        type=Path,
        default=Path(".rigor/audits"),
    )
    campaign_create.add_argument("--project", required=True)
    campaign_create.add_argument("--campaign-id", required=True)
    campaign_create.add_argument("--actor", required=True)
    campaign_create.add_argument("--expected-runs", type=int, default=2)
    campaign_create.add_argument(
        "--purpose",
        choices=("diagnostic", "promotion"),
        default="diagnostic",
    )
    campaign_create.add_argument("--required-model-witnesses", type=int)
    add_git_trust_arguments(campaign_create)
    campaign_create.set_defaults(handler=_campaign_create_command)

    campaign_run = subparsers.add_parser(
        "campaign-run",
        help="Execute and attest one independent campaign run.",
    )
    campaign_run.add_argument("--campaign", type=Path, required=True)
    campaign_run.add_argument("--run-id", required=True)
    campaign_run.add_argument("--agent", required=True)
    campaign_run.add_argument("--session", required=True)
    campaign_run.add_argument("--provider", required=True)
    campaign_run.add_argument("--model", required=True)
    campaign_run.add_argument("--model-family", required=True)
    campaign_run.add_argument("--operator", required=True)
    campaign_run.add_argument(
        "--allow-native-audits",
        action="store_true",
        help="Consent to run declared commands in the read-only native sandbox.",
    )
    add_git_trust_arguments(campaign_run)
    campaign_run.set_defaults(handler=_campaign_run_command)

    campaign_compare = subparsers.add_parser(
        "campaign-compare",
        help="Compare campaign runs and reviews for diligence and divergence.",
    )
    campaign_compare.add_argument("--campaign", type=Path, required=True)
    campaign_compare.add_argument("--comparison-id", required=True)
    campaign_compare.add_argument("--actor", required=True)
    add_git_trust_arguments(campaign_compare)
    campaign_compare.set_defaults(handler=_campaign_compare_command)
