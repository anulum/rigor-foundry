# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Markdown summary of an audit report
"""Show an audit report to people, every result as a candidate."""

from __future__ import annotations

from collections import Counter

from .candidate_anchor import RepositoryTreeAnchor
from .models import AuditReport
from .render_output import display_text, markdown_code_span


def markdown_summary(report: AuditReport) -> str:
    """Render a report summary that labels every result as a candidate.

    Parameters
    ----------
    report : AuditReport
        Integrity-verified audit report.

    Returns
    -------
    str
        Markdown summary with category/rule counts and verification caveat.

    """
    categories = Counter(candidate.category for candidate in report.candidates)
    rules = Counter(candidate.rule_id for candidate in report.candidates)
    lines = [
        "# Repository audit candidate report",
        "",
        "> Static candidates are not defect verdicts. Verify each candidate against the real",
        "> production surface before promoting it into a TODO or changing code.",
        "",
        f"- Repository: {markdown_code_span(report.repository_root)}",
        f"- HEAD: `{report.head}`",
        f"- HEAD tree: `{report.head_tree}`",
        f"- Git object format: `{report.git_object_format}`",
        f"- Branch: {markdown_code_span(report.branch)}",
        f"- Tracked-content digest: `{report.tracked_content_digest}`",
        f"- Git version: `{report.git_provenance.version}`",
        f"- Git executable digest: `{report.git_provenance.executable_digest}`",
        f"- Git trust-policy digest: `{report.git_provenance.trust_policy_digest}`",
        f"- Policy digest: `{report.policy_digest}`",
        f"- Ignored-inventory digest: `{report.ignored_inventory_digest}`",
        f"- Report digest: `{report.report_digest}`",
        f"- Tracked files: {report.tracked_file_count}",
        f"- Dirty tracked paths: {len(report.dirty_paths)}",
        f"- Declared ignored paths: {len(report.ignored_inventory_evidence)}",
        f"- Candidates: {len(report.candidates)}",
        "",
        "## Categories",
        "",
    ]
    lines.extend(f"- `{category}`: {categories[category]}" for category in sorted(categories))
    lines.extend(("", "## Rules", ""))
    lines.extend(f"- `{rule}`: {rules[rule]}" for rule in sorted(rules))
    lines.extend(("", "## Ignored inventory", ""))
    if not report.ignored_inventory_evidence:
        lines.append("- No ignored paths were declared.")
    for item in report.ignored_inventory_evidence:
        lines.append(
            f"- `{item.evidence_id}`: {markdown_code_span(item.path)}; capture `{item.capture}`; "
            f"status `{item.status}`; kind `{item.observed_kind or '-'}`; "
            f"bytes `{item.byte_size if item.byte_size is not None else '-'}`; "
            f"SHA-256 `{item.content_sha256 or '-'}`; reason `{item.reason}`"
        )
    lines.extend(("", "## Candidates", ""))
    for candidate in report.candidates:
        anchor = candidate.anchor
        location = (
            f"{anchor.path}:{anchor.line_start}"
            if anchor.line_start == anchor.line_end
            else f"{anchor.path}:{anchor.line_start}-{anchor.line_end}"
        )
        anchor_identity = (
            f"tree `{anchor.tree_oid}`; tracked content SHA-256 `{anchor.tracked_content_sha256}`"
            if isinstance(anchor, RepositoryTreeAnchor)
            else f"blob `{anchor.blob_oid}`; content SHA-256 `{anchor.content_sha256}`"
        )
        related = tuple(
            f"- Related: {item.role} {markdown_code_span(f'{item.anchor.path}:{item.anchor.line_start}')}; "
            f"blob `{item.anchor.blob_oid}`"
            for item in report.related_to(candidate.candidate_id)
        )
        lines.extend(
            (
                f"### `{candidate.candidate_id}`",
                "",
                f"- Rule: `{candidate.rule_id}` (`{candidate.category}`, "
                f"confidence hint `{candidate.confidence}`)",
                f"- Location: {markdown_code_span(location)} ({anchor.kind})",
                f"- Anchor: {anchor_identity}",
                *related,
                f"- Evidence: {display_text(candidate.evidence)}",
                f"- Why review: {display_text(candidate.rationale)}",
                f"- Verification: {display_text(candidate.verification)}",
                "",
            )
        )
    return "\n".join(lines).rstrip() + "\n"
