# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — commands on the reviews of a report
"""Write review templates, check reviews against their report and export both as SARIF."""

from __future__ import annotations

import argparse
from pathlib import Path

from .cli_parsers import SubParsers
from .models import AuditReport, reviews_from_path, reviews_to_json
from .render_output import display_text
from .review import review_templates, validate_reviews
from .safe_output import write_new_output
from .sarif import report_sarif
from .sarif_github_profile import GITHUB_CODE_SCANNING_PROFILE


def _review_template_command(args: argparse.Namespace) -> int:
    """Write deliberately non-promotable review templates."""
    report = AuditReport.from_path(args.report)
    write_new_output(args.output, reviews_to_json(review_templates(report)))
    return 0


def _validate_review_command(args: argparse.Namespace) -> int:
    """Validate review evidence against its exact report."""
    report = AuditReport.from_path(args.report)
    reviews = reviews_from_path(args.review)
    errors = validate_reviews(report, reviews)
    if errors:
        print("repository audit review: FAIL")
        for error in errors:
            print(f"- {display_text(error)}")
        return 1
    print("repository audit review: PASS")
    return 0


def _sarif_command(args: argparse.Namespace) -> int:
    """Export one verified report and optional review ledger as SARIF."""
    report = AuditReport.from_path(args.report)
    reviews = () if args.review is None else reviews_from_path(args.review)
    output = report_sarif(report, reviews, profile=args.profile)
    if args.output is None:
        print(output, end="")
    else:
        write_new_output(args.output, output)
    return 0


def add_review_commands(subparsers: SubParsers) -> None:
    """Register the commands on the reviews of a report."""
    template = subparsers.add_parser(
        "review-template",
        help="Create needs-evidence review records for a report.",
    )
    template.add_argument("--report", type=Path, required=True)
    template.add_argument("--output", type=Path, required=True)
    template.set_defaults(handler=_review_template_command)

    validate = subparsers.add_parser(
        "validate-review",
        help="Validate evidence decisions against a report.",
    )
    validate.add_argument("--report", type=Path, required=True)
    validate.add_argument("--review", type=Path, required=True)
    validate.set_defaults(handler=_validate_review_command)

    sarif = subparsers.add_parser(
        "sarif",
        help="Export candidates and optional review verdicts as deterministic SARIF 2.1.0.",
    )
    sarif.add_argument("--report", type=Path, required=True)
    sarif.add_argument("--review", type=Path)
    sarif.add_argument("--output", type=Path)
    sarif.add_argument(
        "--profile",
        choices=(GITHUB_CODE_SCANNING_PROFILE,),
        help="Emit a consumer profile instead of the complete canonical export.",
    )
    sarif.set_defaults(handler=_sarif_command)
