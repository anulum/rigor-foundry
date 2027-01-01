# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tracked code that no rule could read
"""Report the tracked code that the rules pass over, so that no scan looks clean because of it.

A rule finds nothing in a file that it cannot read. Two kinds of files are such: content that is no
bounded UTF-8 text, and Python that the running interpreter does not parse, often because it is
written for a later version.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final

from .candidate_anchor import CandidateAnchor, RepositoryTreeAnchor, TrackedBlobAnchor
from .git_inventory import GitInventory, TrackedFile
from .language_capabilities import NOTEBOOK_SUFFIXES, is_test_path, suffixes_with
from .models import AuditPolicy, Candidate
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

_RULE: Final = "GV002-unscanned-tracked-code"
# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        _RULE: RuleGuidance(
            rationale="A tracked code or test path was outside the scanner's parsed scope.",
            verification=(
                "Inspect the Git object and worktree path directly and establish whether it "
                "is an intentional symlink, submodule, binary or generated owner, or Python "
                "for a later version than the one that runs the scan. Scan with that version "
                "or configure a specific auditor; a clean claim is forbidden while the path "
                "remains unexplained."
            ),
        ),
    }
)
_SCANNABLE_EXTENSIONS: Final = suffixes_with("scope") | NOTEBOOK_SUFFIXES


def _candidate(item: TrackedFile, anchor: CandidateAnchor, symbol: str, more: str) -> Candidate:
    """Return the candidate of one file that no rule could read."""
    return Candidate.build(
        category="governance",
        rule_id=_RULE,
        anchor=anchor,
        symbol=symbol,
        evidence=f"content_kind={item.content_kind}; {more}",
        confidence="high",
        rationale=RULE_GUIDANCE[_RULE].rationale,
        verification=RULE_GUIDANCE[_RULE].verification,
    )


def scan_unread_content(inventory: GitInventory) -> tuple[Candidate, ...]:
    """Return a candidate for each tracked code file whose content is no bounded text.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.

    Returns
    -------
    tuple[Candidate, ...]
        One candidate for every submodule and for every file with a suffix of code that is a
        link, missing, binary or too large.
    """
    return tuple(
        _candidate(
            item,
            RepositoryTreeAnchor.build(inventory, path=item.path)
            if item.scanned_blob_id is None
            else TrackedBlobAnchor.build(item, line_start=1),
            item.content_kind,
            f"byte_size={item.byte_size}",
        )
        for item in inventory.files
        if item.text is None
        and (
            item.content_kind == "gitlink"
            or PurePosixPath(item.path).suffix.lower() in _SCANNABLE_EXTENSIONS
        )
    )


def unparsed_python_candidates(
    source: SourceFile, *, policy: AuditPolicy
) -> tuple[Candidate, ...]:
    """Return the candidate of one Python file that does not parse.

    Parameters
    ----------
    source : SourceFile
        The file.
    policy : AuditPolicy
        Repository policy with the test roots. A test that does not parse has a rule of its own.

    Returns
    -------
    tuple[Candidate, ...]
        One candidate at the line that the parser names, or none.
    """
    error = source.syntax_error
    if error is None or is_test_path(source.item.path, policy.test_roots):
        return ()
    anchor = TrackedBlobAnchor.build(source.item, line_start=source.syntax_error_line)
    return (_candidate(source.item, anchor, "python-syntax", f"parser_message={error.msg}"),)
