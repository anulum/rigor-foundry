# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — historical audit-report identity
"""Validate exact historical report records for evidence replay and comparison."""

from __future__ import annotations

from .audit_primitives import (
    LEGACY_REPORT_SCHEMA_VERSION,
    SCHEMA_VERSION,
    canonical_digest,
    require_integer,
    require_mapping,
    require_string,
    require_string_tuple,
)
from .candidate_anchor import Candidate, candidate_object_format_errors
from .git_provenance import GitExecutableProvenance
from .ignored_inventory import ignored_inventory_digest, parse_ignored_evidence_array
from .model_primitives import require_digest
from .models import (
    LEGACY_REPORT_FIELDS,
    REPORT_FIELDS,
    AuditPolicy,
    AuditReport,
    parse_related_anchors,
    related_anchor_errors_in_report,
)


def verify_historical_report(report: AuditReport, field: str) -> None:
    """Verify the exact report envelope with its own rule-pack identity.

    Parameters
    ----------
    report : AuditReport
        Report carrying the original envelope and its nested records.
    field : str
        Name to include in diagnostic messages for the report.

    Raises
    ------
    ValueError
        A digest, record identity, anchor or object-format relation is invalid.
    """
    document = report.to_dict()
    body = dict(document)
    recorded_digest = body.pop("report_digest", None)
    if recorded_digest != report.report_digest or canonical_digest(body) != report.report_digest:
        raise ValueError(f"{field} report digest does not match report content")
    if report.policy_digest != report.policy.policy_digest:
        raise ValueError(f"{field} policy digest does not match report policy")
    AuditPolicy.from_dict(report.policy.to_dict())
    GitExecutableProvenance.from_dict(report.git_provenance.to_dict())
    for candidate in report.candidates:
        Candidate.from_dict(candidate.to_dict())
    candidate_ids = tuple(candidate.candidate_id for candidate in report.candidates)
    if len(candidate_ids) != len(set(candidate_ids)):
        raise ValueError(f"{field} report contains duplicate candidate identities")
    anchor_errors = candidate_object_format_errors(report.git_object_format, report.candidates)
    if anchor_errors:
        raise ValueError(f"{field} report: {'; '.join(anchor_errors)}")
    related_errors = related_anchor_errors_in_report(
        report.candidates, report.related_anchors, report.git_object_format
    )
    if related_errors:
        raise ValueError(f"{field} report: {'; '.join(related_errors)}")
    if (
        ignored_inventory_digest(report.ignored_inventory_evidence)
        != report.ignored_inventory_digest
    ):
        raise ValueError(f"{field} ignored inventory digest does not match report evidence")


def parse_historical_report(value: object) -> AuditReport:
    """Rebuild a report from its own schema and verify its original identity.

    Parameters
    ----------
    value : object
        Decoded audit-report schema 1.3 or 1.4 with its original digests.

    Returns
    -------
    AuditReport
        The original report with its embedded scanner and rule-pack identities.

    Raises
    ------
    ValueError
        The report, its nested records or its identities are invalid.
    """
    data = require_mapping(value, "historical audit report")
    schema_version = data.get("schema_version")
    if schema_version == SCHEMA_VERSION:
        fields, schema = REPORT_FIELDS, SCHEMA_VERSION
    elif schema_version == LEGACY_REPORT_SCHEMA_VERSION:
        fields, schema = LEGACY_REPORT_FIELDS, LEGACY_REPORT_SCHEMA_VERSION
    else:
        raise ValueError("unsupported historical audit-report schema version")
    if frozenset(data) != fields:
        raise ValueError("historical audit-report fields do not match the schema")
    related = (
        parse_related_anchors(data.get("related_anchors"))
        if schema_version == SCHEMA_VERSION
        else ()
    )
    raw_candidates = data.get("candidates")
    raw_ignored = data.get("ignored_inventory_evidence")
    if not isinstance(raw_candidates, list):
        raise ValueError("historical audit-report candidates must be an array")
    ignored = parse_ignored_evidence_array(raw_ignored)
    policy = AuditPolicy.from_dict(data.get("policy"))
    declarations = tuple(
        (item.evidence_id, item.path, item.capture) for item in policy.ignored_inventory
    )
    observations = tuple((item.evidence_id, item.path, item.capture) for item in ignored)
    if declarations != observations:
        raise ValueError("historical ignored evidence does not match policy declarations")
    object_format = require_string(data.get("git_object_format"), "report.git_object_format")
    if object_format not in {"sha1", "sha256"}:
        raise ValueError("historical report Git object format is unsupported")
    head = require_string(data.get("head"), "report.head")
    head_tree = require_string(data.get("head_tree"), "report.head_tree")
    expected_length = 40 if object_format == "sha1" else 64
    if len(head) != expected_length or len(head_tree) != expected_length:
        raise ValueError("historical report Git identities contradict object format")
    report = AuditReport(
        scanner_version=require_string(data.get("scanner_version"), "report.scanner_version"),
        repository_root=require_string(data.get("repository_root"), "report.repository_root"),
        head=head,
        head_tree=head_tree,
        git_object_format=object_format,
        branch=require_string(data.get("branch"), "report.branch"),
        tracked_content_digest=require_digest(
            data.get("tracked_content_digest"), "report.tracked_content_digest"
        ),
        dirty_paths=require_string_tuple(data.get("dirty_paths"), "report.dirty_paths"),
        tracked_file_count=require_integer(
            data.get("tracked_file_count"), "report.tracked_file_count"
        ),
        git_provenance=GitExecutableProvenance.from_dict(data.get("git_provenance")),
        policy=policy,
        ignored_inventory_evidence=ignored,
        candidates=tuple(Candidate.from_dict(item) for item in raw_candidates),
        rule_pack_version=require_string(
            data.get("rule_pack_version"), "report.rule_pack_version"
        ),
        rule_pack_digest=require_digest(data.get("rule_pack_digest"), "report.rule_pack_digest"),
        policy_digest=require_digest(data.get("policy_digest"), "report.policy_digest"),
        ignored_inventory_digest=require_digest(
            data.get("ignored_inventory_digest"), "report.ignored_inventory_digest"
        ),
        report_digest=require_digest(data.get("report_digest"), "report.report_digest"),
        related_anchors=related,
        schema_version=schema,
    )
    verify_historical_report(report, "historical")
    return report
