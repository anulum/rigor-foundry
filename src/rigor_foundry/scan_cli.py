# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — commands that scan a repository
"""``rigor scan`` and ``rigor scan-revision`` report candidates and change nothing."""

from __future__ import annotations

import argparse
from pathlib import Path

from .audit_markdown import markdown_summary
from .candidate_anchor import Candidate
from .cli_parsers import SubParsers
from .git_provenance import GitRunner
from .git_trust_cli import add_git_trust_arguments, git_trust_policy
from .incremental_scan import resolve_changed_paths, select_changed_candidates
from .models import AuditReport
from .render_output import display_text
from .safe_output import write_new_output
from .scanner import scan_repository


def _scan_command(args: argparse.Namespace) -> int:
    """Execute the read-only scan command."""
    trust_policy = git_trust_policy(args)
    report = scan_repository(
        args.root, args.policy, git_trust_policy=trust_policy, revision=args.revision
    )
    gating_candidates = report.candidates
    changed_summary: str | None = None
    if args.changed_since is not None:
        changed_paths = resolve_changed_paths(
            GitRunner(trust_policy), args.root, args.changed_since
        )
        gating_candidates = select_changed_candidates(report.candidates, changed_paths)
        changed_summary = _changed_scan_summary(
            args.changed_since, report, changed_paths, gating_candidates
        )
    wrote_output = False
    if args.json_out is not None:
        write_new_output(args.json_out, report.to_json())
        wrote_output = True
    if args.markdown_out is not None:
        write_new_output(args.markdown_out, markdown_summary(report))
        wrote_output = True
    if changed_summary is not None:
        print(changed_summary)
    elif not wrote_output:
        print(report.to_json(), end="")
    if args.fail_on_candidates and gating_candidates:
        return 1
    return 0


def _changed_scan_summary(
    reference: str,
    report: AuditReport,
    changed_paths: frozenset[str],
    gating_candidates: tuple[Candidate, ...],
) -> str:
    """Return a deterministic human summary of the changed-files scan view."""
    header = (
        f"changed-files view since {reference}: {len(gating_candidates)} of "
        f"{len(report.candidates)} candidate(s) in {len(changed_paths)} changed file(s) "
        f"(report digest {report.report_digest})"
    )
    lines = [
        f"- {candidate.rule_id} {display_text(candidate.path)}:{candidate.line}"
        for candidate in gating_candidates
    ]
    return "\n".join([header, *lines])


def add_scan_commands(subparsers: SubParsers) -> None:
    """Register the scan of the working tree and of one commit."""
    scan = subparsers.add_parser("scan", help="Emit read-only static audit candidates.")
    revision = subparsers.add_parser("scan-revision", help="Audit one exact local Git commit.")
    for command in (scan, revision):
        command.add_argument("--root", type=Path, required=True)
        command.add_argument("--policy", type=Path)
        command.add_argument("--json-out", type=Path)
        command.add_argument("--markdown-out", type=Path)
        command.add_argument("--fail-on-candidates", action="store_true")
        add_git_trust_arguments(command)
    scan.add_argument("--changed-since", help="Gate changed files and retain the full report.")
    scan.set_defaults(handler=_scan_command, revision=None)
    revision.add_argument("revision", help="Full SHA-1 or SHA-256 commit object ID.")
    revision.set_defaults(handler=_scan_command, changed_since=None)
