# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — reliability candidate scanner
"""Collect bounded static reliability signals from tracked Python."""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .candidate_anchor import TrackedBlobAnchor
from .git_inventory import GitInventory
from .models import AuditPolicy, Candidate, Confidence
from .python_syntax import SyntaxNodes
from .rule_families import FileFamily, scan_files
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "RL001-bare-except": RuleGuidance(
            rationale=(
                "A bare except catches every exception, including SystemExit and "
                "KeyboardInterrupt, so it hides real failures and blocks interruption."
            ),
            verification=(
                "Catch the specific exception types the block can actually handle, or "
                "re-raise after recording context; never swallow BaseException silently."
            ),
        ),
        "RL002-mutable-default-argument": RuleGuidance(
            rationale=(
                "A mutable default argument is created once and shared across every "
                "call, so state leaks between invocations."
            ),
            verification=(
                "Default the parameter to None and create the list, dict, or set inside "
                "the function body, or confirm the shared instance is genuinely intended."
            ),
        ),
    }
)

_MUTABLE_BUILTINS: frozenset[str] = frozenset({"list", "dict", "set"})


@dataclass(frozen=True)
class _Signal:
    """One classified reliability signal for a line."""

    rule_id: str
    confidence: Confidence
    rationale: str
    verification: str


_BARE_EXCEPT = _Signal(
    rule_id="RL001-bare-except",
    confidence="high",
    rationale=RULE_GUIDANCE["RL001-bare-except"].rationale,
    verification=RULE_GUIDANCE["RL001-bare-except"].verification,
)
_MUTABLE_DEFAULT = _Signal(
    rule_id="RL002-mutable-default-argument",
    confidence="high",
    rationale=RULE_GUIDANCE["RL002-mutable-default-argument"].rationale,
    verification=RULE_GUIDANCE["RL002-mutable-default-argument"].verification,
)


def _is_mutable_default(node: ast.expr) -> bool:
    """Return whether a default expression constructs a fresh mutable container."""
    if isinstance(node, (ast.List, ast.Dict, ast.Set)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _MUTABLE_BUILTINS
        and not node.args
        and not node.keywords
    )


def _mutable_default_lines(syntax: SyntaxNodes) -> list[int]:
    """Return the lines of mutable default arguments in every function definition."""
    lines: list[int] = []
    functions: tuple[ast.FunctionDef | ast.AsyncFunctionDef, ...] = (
        *syntax.nodes(ast.FunctionDef),
        *syntax.nodes(ast.AsyncFunctionDef),
    )
    for node in functions:
        defaults = [
            *node.args.defaults,
            *(item for item in node.args.kw_defaults if item is not None),
        ]
        lines.extend(default.lineno for default in defaults if _is_mutable_default(default))
    return lines


def _bare_except_lines(syntax: SyntaxNodes) -> list[int]:
    """Return the lines of every bare ``except:`` handler."""
    return [node.lineno for node in syntax.nodes(ast.ExceptHandler) if node.type is None]


def reliability_candidates(source: SourceFile) -> tuple[Candidate, ...]:
    """Return the reliability candidates of one tracked Python file.

    Parameters
    ----------
    source : SourceFile
        The file. Every tracked Python file is in scope.

    Returns
    -------
    tuple[Candidate, ...]
        The candidates by line.
    """
    syntax = source.syntax
    if syntax is None:
        return ()
    item = source.item
    findings: list[tuple[int, _Signal, str]] = []
    findings.extend((line, _BARE_EXCEPT, "except") for line in _bare_except_lines(syntax))
    findings.extend((line, _MUTABLE_DEFAULT, "default") for line in _mutable_default_lines(syntax))
    return tuple(
        Candidate.build(
            category="reliability",
            rule_id=signal.rule_id,
            anchor=TrackedBlobAnchor.build(item, line_start=line),
            symbol=symbol,
            evidence=source.line_evidence(line),
            confidence=signal.confidence,
            rationale=signal.rationale,
            verification=signal.verification,
        )
        for line, signal, symbol in sorted(findings, key=lambda finding: (finding[0], finding[2]))
    )


def scan_reliability(
    inventory: GitInventory,
    policy: AuditPolicy,
) -> tuple[Candidate, ...]:
    """Return bounded reliability candidates for the tracked Python surface.

    Parameters
    ----------
    inventory : GitInventory
        Read-only tracked-content inventory of the repository.
    policy : AuditPolicy
        Repository audit policy (accepted for signature parity; every tracked
        Python file is in scope).

    Returns
    -------
    tuple[Candidate, ...]
        Deterministic, anchored, needs-evidence candidates.
    """
    del policy
    return scan_files(inventory, FileFamily(reliability_candidates))
