# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that promotes a verified finding
"""``rigor promote`` shows or appends one verified finding of a current report."""

from __future__ import annotations

import argparse
from pathlib import Path

from .campaign_promotion import validate_promotion_campaign
from .cli_parsers import SubParsers
from .git_trust_cli import add_git_trust_arguments, git_trust_policy
from .models import AuditReport, ReviewRecord, reviews_from_path
from .render_output import display_text
from .review import append_todo_entry, render_todo_entry, validate_reviews
from .scanner import scan_repository


def _selected_review(reviews: tuple[ReviewRecord, ...], candidate_id: str) -> ReviewRecord:
    """Return one uniquely selected review."""
    matches = tuple(review for review in reviews if review.candidate_id == candidate_id)
    if len(matches) != 1:
        raise ValueError("candidate-id must select exactly one review")
    return matches[0]


def _promote_command(args: argparse.Namespace) -> int:
    """Preview or explicitly append one current verified finding."""
    report = AuditReport.from_path(args.report)
    reviews = reviews_from_path(args.review)
    review = _selected_review(reviews, args.candidate_id)
    errors = validate_reviews(report, (review,))
    if errors:
        raise ValueError("review validation failed: " + "; ".join(errors))
    validate_promotion_campaign(
        args.campaign,
        args.comparison,
        report,
        review,
    )
    trust_policy = git_trust_policy(args)
    current = scan_repository(
        args.root,
        args.policy,
        git_trust_policy=trust_policy,
    )
    if Path(report.repository_root).resolve() != Path(current.repository_root).resolve():
        raise ValueError("report belongs to a different repository root")
    if current.head != report.head:
        raise ValueError("report HEAD is stale; rescan and re-review before promotion")
    if current.tracked_content_digest != report.tracked_content_digest:
        raise ValueError("report tracked content is stale; rescan and re-review before promotion")
    if current.policy_digest != report.policy_digest:
        raise ValueError("report policy is stale; rescan and re-review before promotion")
    if (
        current.ignored_inventory_evidence != report.ignored_inventory_evidence
        or current.ignored_inventory_digest != report.ignored_inventory_digest
    ):
        raise ValueError(
            "report ignored inventory is stale; rescan and re-review before promotion"
        )
    if current.git_provenance.identity_digest != report.git_provenance.identity_digest:
        raise ValueError("report Git executable provenance is stale; rescan before promotion")
    if review.candidate_id not in {candidate.candidate_id for candidate in current.candidates}:
        raise ValueError("candidate is absent or changed in the current tracked tree")
    entry = render_todo_entry(report, review)
    if not args.apply:
        print(entry, end="")
        return 0
    append_todo_entry(
        Path(current.repository_root),
        args.todo,
        entry,
        review.candidate_id,
        git_trust_policy=trust_policy,
        expected_git_provenance=current.git_provenance,
    )
    print(f"promoted verified finding {review.candidate_id} to {display_text(str(args.todo))}")
    return 0


def add_promote_command(subparsers: SubParsers) -> None:
    """Register the command that promotes one finding."""
    promote = subparsers.add_parser(
        "promote",
        help="Preview or append one current verified finding to a canonical TODO.",
    )
    promote.add_argument("--root", type=Path, required=True)
    promote.add_argument("--policy", type=Path)
    promote.add_argument("--report", type=Path, required=True)
    promote.add_argument("--review", type=Path, required=True)
    promote.add_argument("--campaign", type=Path, required=True)
    promote.add_argument("--comparison", type=Path, required=True)
    promote.add_argument("--candidate-id", required=True)
    promote.add_argument("--todo", type=Path, required=True)
    promote.add_argument("--apply", action="store_true")
    add_git_trust_arguments(promote)
    promote.set_defaults(handler=_promote_command)
