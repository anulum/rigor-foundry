# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that prepares a repository
"""``rigor bootstrap`` writes a policy and a canonical TODO once."""

from __future__ import annotations

import argparse
from pathlib import Path

from .bootstrap import bootstrap_repository
from .cli_parsers import SubParsers
from .git_trust_cli import add_git_trust_arguments, git_trust_policy
from .render_output import display_text


def _bootstrap_command(args: argparse.Namespace) -> int:
    """Create one explicit adopter policy and canonical ignored TODO."""
    result = bootstrap_repository(
        args.root,
        policy_path=args.policy,
        todo_path=args.todo,
        review_ledger_path=args.review_ledger,
        source_roots=tuple(args.source_root),
        test_roots=tuple(args.test_root),
        source_line_threshold=args.source_line_threshold,
        test_line_threshold=args.test_line_threshold,
        git_trust_policy=git_trust_policy(args),
    )
    print(
        "created adopter bootstrap: "
        f"policy={display_text(str(result.policy_path))}; TODO={display_text(str(result.todo_path))}; "
        f"policy_digest={result.policy_digest}"
    )
    return 0


def add_bootstrap_command(subparsers: SubParsers) -> None:
    """Register the command that prepares a repository."""
    bootstrap = subparsers.add_parser(
        "bootstrap",
        help="Create an explicit policy and ignored canonical TODO without overwrite.",
    )
    bootstrap.add_argument("--root", type=Path, required=True)
    bootstrap.add_argument("--policy", type=Path, required=True)
    bootstrap.add_argument("--todo", type=Path, required=True)
    bootstrap.add_argument("--review-ledger", type=Path, required=True)
    bootstrap.add_argument("--source-root", type=Path, action="append", required=True)
    bootstrap.add_argument("--test-root", type=Path, action="append", required=True)
    bootstrap.add_argument("--source-line-threshold", type=int, default=700)
    bootstrap.add_argument("--test-line-threshold", type=int, default=1000)
    add_git_trust_arguments(bootstrap)
    bootstrap.set_defaults(handler=_bootstrap_command)
