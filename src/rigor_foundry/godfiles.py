# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — cross-language responsibility-size scanner
"""Collect large-file responsibility and registry-drift candidates."""

from __future__ import annotations

import ast
import json
import re
from collections import Counter
from collections.abc import Mapping
from functools import partial
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final, cast

from .candidate_anchor import RepositoryTreeAnchor, TrackedBlobAnchor
from .git_inventory import GitInventory
from .language_capabilities import is_test_path, suffixes_with
from .models import AuditPolicy, Candidate
from .python_syntax import SyntaxNodes
from .rule_families import FileFamily, scan_files
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "GF001-large-responsibility-owner": RuleGuidance(
            rationale=(
                "The file exceeds the configured review threshold; line count opens a "
                "responsibility audit but is not itself a GodFile verdict."
            ),
            verification=(
                "Read the full file, classify each top-level responsibility and direct "
                "dependency, trace every public consumer and test owner, then record one "
                "cohesive responsibility with a reopen trigger or split mixed ownership "
                "behind stable contracts."
            ),
        ),
        "GF002-missing-size-registry": RuleGuidance(
            rationale="Configured GodFile responsibility evidence cannot be loaded.",
            verification="Restore the tracked registry and rerun its native strict audit.",
        ),
        "GF005-size-decision-drift": RuleGuidance(
            rationale="A reviewed large-file decision no longer matches the tracked tree.",
            verification=(
                "Re-read the complete file, re-evaluate its responsibility/dependencies "
                "and reopen trigger, then update the registry only after that review."
            ),
        ),
        "GF003-invalid-size-registry": RuleGuidance(
            rationale="Configured GodFile responsibility evidence is malformed.",
            verification="Run the repository-native module-size registry parser and repair it.",
        ),
        "GF004-incomplete-size-decision": RuleGuidance(
            rationale="A large-file decision lacks required responsibility evidence.",
            verification=(
                "Read the complete owner and record current responsibility, direct "
                "dependency boundary, exact line count, disposition, and reopen trigger."
            ),
        ),
    }
)

_CODE_EXTENSIONS = suffixes_with("responsibility")

_DEFINITION_PATTERNS = (
    re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)"),
    re.compile(r"^\s*(?:export\s+)?(?:class|interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)"),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"^\s*function\s+([A-Za-z_][A-Za-z0-9_!]*)"),
    re.compile(r"^\s*(?:def|theorem|lemma|structure|inductive)\s+([A-Za-z_][A-Za-z0-9_']*)"),
    re.compile(r"^\s*(?:class|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"),
)

_IMPORT_PATTERN = re.compile(
    r"^\s*(?:from\s+([^\s]+)\s+import|import\s+([^\s;]+)|use\s+([^;]+)|"
    r"require\s*\(([^)]+)\)|using\s+([^\s;]+))"
)

_COMMON_TOKENS = frozenset(
    {
        "get",
        "set",
        "is",
        "has",
        "to",
        "from",
        "build",
        "create",
        "make",
        "run",
        "load",
        "write",
        "read",
        "validate",
        "check",
        "test",
        "main",
        "new",
        "default",
    }
)
_DECISION_FIELDS: Final = (
    "path",
    "lines",
    "responsibility",
    "dependency_boundary",
    "reassess_when",
)


def _physical_lines(text: str) -> int:
    """Return physical line count with the repository module-size convention."""
    if not text:
        return 0
    encoded = text.encode("utf-8")
    return encoded.count(b"\n") + int(not encoded.endswith(b"\n"))


def _split_symbol(symbol: str) -> tuple[str, ...]:
    """Split one identifier into lower-case responsibility tokens."""
    camel = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", symbol)
    return tuple(
        token.lower()
        for token in re.split(r"[^A-Za-z0-9]+", camel)
        if len(token) > 2 and token.lower() not in _COMMON_TOKENS
    )


def _python_metrics(syntax: SyntaxNodes | None) -> tuple[tuple[str, ...], int]:
    """Return top-level Python symbols and distinct import count."""
    if syntax is None:
        return (), 0
    symbols = tuple(
        node.name
        for node in syntax.tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    imports = {alias.name for node in syntax.nodes(ast.Import) for alias in node.names}
    imports.update(node.module for node in syntax.nodes(ast.ImportFrom) if node.module)
    return symbols, len(imports)


def _text_metrics(text: str) -> tuple[tuple[str, ...], int]:
    """Return approximate cross-language symbols and import count."""
    symbols: list[str] = []
    imports: set[str] = set()
    for line in text.splitlines():
        for expression in _DEFINITION_PATTERNS:
            match = expression.match(line)
            if match is not None:
                symbols.append(match.group(1))
                break
        import_match = _IMPORT_PATTERN.match(line)
        if import_match is not None:
            imports.add(next(group for group in import_match.groups() if group is not None))
    return tuple(symbols), len(imports)


def _responsibility_metrics(source: SourceFile, text: str) -> tuple[int, int, tuple[str, ...]]:
    """Return definition count, import fan-out, and dominant symbol tokens."""
    if source.item.path.endswith(".py"):
        symbols, imports = _python_metrics(source.syntax)
    elif source.item.path.endswith(".pyi"):
        symbols, imports = _python_metrics(SourceFile(source.item, ".pyi").syntax)
    else:
        symbols, imports = _text_metrics(text)
    token_counts = Counter(token for symbol in symbols for token in _split_symbol(symbol))
    dominant = tuple(token for token, _count in token_counts.most_common(8))
    return len(symbols), imports, dominant


def large_file_candidates(source: SourceFile, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return the responsibility-review candidate of one large code file.

    Parameters
    ----------
    source : SourceFile
        The file, of any language. Only a large Python file is parsed.
    policy : AuditPolicy
        Repository policy with the line thresholds and the test roots.

    Returns
    -------
    tuple[Candidate, ...]
        One candidate for a file above its threshold.
    """
    item = source.item
    if item.text is None or PurePosixPath(item.path).suffix.lower() not in _CODE_EXTENSIONS:
        return ()
    is_test = is_test_path(item.path, policy.test_roots)
    threshold = policy.test_line_threshold if is_test else policy.source_line_threshold
    lines = _physical_lines(item.text)
    if lines <= threshold:
        return ()
    definitions, imports, tokens = _responsibility_metrics(source, item.text)
    evidence = (
        f"lines={lines}; threshold={threshold}; definitions={definitions}; "
        f"import_fanout={imports}; symbol_families={','.join(tokens) or 'none'}"
    )
    return (
        Candidate.build(
            category="godfile",
            rule_id="GF001-large-responsibility-owner",
            anchor=TrackedBlobAnchor.build(item, line_start=1, line_end=max(1, lines)),
            symbol="test" if is_test else "source",
            evidence=evidence,
            confidence="medium",
            rationale=RULE_GUIDANCE["GF001-large-responsibility-owner"].rationale,
            verification=RULE_GUIDANCE["GF001-large-responsibility-owner"].verification,
        ),
    )


def _registry_rows(value: object) -> tuple[dict[str, object], ...]:
    """Return module-size registry rows or reject the document."""
    if not isinstance(value, dict):
        raise ValueError("registry root must be an object")
    data = cast(dict[str, object], value)
    raw_rows = data.get("files")
    if not isinstance(raw_rows, list):
        raise ValueError("registry files must be an array")
    rows: list[dict[str, object]] = []
    for raw in raw_rows:
        if not isinstance(raw, dict) or not all(isinstance(key, str) for key in raw):
            raise ValueError("registry row must be an object with string keys")
        rows.append(cast(dict[str, object], raw))
    return tuple(rows)


def _is_stated(field: str, value: object) -> bool:
    """Return whether one field of a size decision has a value of its own type."""
    if field == "lines":
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, str) and bool(value.strip())


def scan_size_registries(
    inventory: GitInventory,
    policy: AuditPolicy,
) -> tuple[Candidate, ...]:
    """Return stale or incomplete module-size registry candidates.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.
    policy : AuditPolicy
        Repository policy with the paths of the registries.

    Returns
    -------
    tuple[Candidate, ...]
        One candidate for each registry or entry that does not describe its file.
    """
    by_path = {item.path: item for item in inventory.files}
    candidates: list[Candidate] = []
    for registry_path in policy.module_size_registries:
        registry = by_path.get(registry_path)
        if registry is None or registry.text is None:
            candidates.append(
                Candidate.build(
                    category="godfile",
                    rule_id="GF002-missing-size-registry",
                    anchor=RepositoryTreeAnchor.build(
                        inventory,
                        path=registry_path,
                    ),
                    symbol="",
                    evidence="configured registry is missing or not UTF-8 text",
                    confidence="high",
                    rationale=RULE_GUIDANCE["GF002-missing-size-registry"].rationale,
                    verification=RULE_GUIDANCE["GF002-missing-size-registry"].verification,
                )
            )
            continue
        try:
            rows = _registry_rows(json.loads(registry.text))
        except (ValueError, json.JSONDecodeError) as exc:
            candidates.append(
                Candidate.build(
                    category="godfile",
                    rule_id="GF003-invalid-size-registry",
                    anchor=TrackedBlobAnchor.build(
                        registry,
                        line_start=1,
                        line_end=max(1, _physical_lines(registry.text)),
                    ),
                    symbol="",
                    evidence=str(exc),
                    confidence="high",
                    rationale=RULE_GUIDANCE["GF003-invalid-size-registry"].rationale,
                    verification=RULE_GUIDANCE["GF003-invalid-size-registry"].verification,
                )
            )
            continue
        for index, row in enumerate(rows):
            invalid = [name for name in _DECISION_FIELDS if not _is_stated(name, row.get(name))]
            if invalid:
                candidates.append(
                    Candidate.build(
                        category="godfile",
                        rule_id="GF004-incomplete-size-decision",
                        anchor=TrackedBlobAnchor.build(
                            registry,
                            line_start=1,
                            line_end=max(1, _physical_lines(registry.text)),
                        ),
                        symbol=f"row-{index}" if "path" in invalid else cast(str, row["path"]),
                        evidence=f"missing_or_invalid={','.join(invalid)}",
                        confidence="high",
                        rationale=RULE_GUIDANCE["GF004-incomplete-size-decision"].rationale,
                        verification=RULE_GUIDANCE["GF004-incomplete-size-decision"].verification,
                    )
                )
                continue
            path_value, recorded_lines = cast(str, row["path"]), cast(int, row["lines"])
            owner = by_path.get(path_value)
            if owner is None or owner.text is None:
                evidence = f"registered path unavailable; recorded_lines={recorded_lines}"
            else:
                current_lines = _physical_lines(owner.text)
                if current_lines == recorded_lines:
                    continue
                evidence = f"recorded_lines={recorded_lines}; current_lines={current_lines}"
            candidates.append(
                Candidate.build(
                    category="godfile",
                    rule_id="GF005-size-decision-drift",
                    anchor=(
                        RepositoryTreeAnchor.build(inventory, path=path_value)
                        if owner is None or owner.scanned_blob_id is None
                        else TrackedBlobAnchor.build(
                            owner,
                            line_start=1,
                            line_end=max(
                                1,
                                _physical_lines(owner.text) if owner.text is not None else 1,
                            ),
                        )
                    ),
                    symbol=registry_path,
                    evidence=evidence,
                    confidence="high",
                    rationale=RULE_GUIDANCE["GF005-size-decision-drift"].rationale,
                    verification=RULE_GUIDANCE["GF005-size-decision-drift"].verification,
                )
            )
    return tuple(candidates)


def scan_godfiles(
    inventory: GitInventory,
    policy: AuditPolicy,
) -> tuple[Candidate, ...]:
    """Return cross-language size and responsibility-evidence candidates.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.
    policy : AuditPolicy
        Repository-local thresholds and registry paths.

    Returns
    -------
    tuple[Candidate, ...]
        Large-owner and stale-registry signals requiring full-file review.

    """
    return (
        *scan_files(inventory, FileFamily(partial(large_file_candidates, policy=policy))),
        *scan_size_registries(inventory, policy),
    )
