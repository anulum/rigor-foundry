# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — operations and observability candidate scanner
"""Collect bounded library-output and credential-logging review signals."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from functools import partial
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final

from .candidate_anchor import TrackedBlobAnchor
from .git_inventory import GitInventory, TrackedFile
from .language_capabilities import is_test_path, repository_path_under_roots
from .models import AuditPolicy, Candidate, Confidence
from .python_output import bound_target_names, print_lines
from .python_syntax import SyntaxNodes
from .rule_families import FileFamily, scan_files
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "OP001-print-in-library-code": RuleGuidance(
            rationale=(
                "Library code writes directly to process output, bypassing "
                "caller-controlled observability and output routing."
            ),
            verification=(
                "Replace incidental output with a returned value or structured logger, "
                "or prove the module is an intentional command boundary."
            ),
        ),
        "OP002-credential-in-log-call": RuleGuidance(
            rationale=(
                "A credential-named expression is passed to an import-bound logging call "
                "and may disclose sensitive material."
            ),
            verification=(
                "Remove or redact the credential value before logging and verify "
                "captured logs contain only non-sensitive identifiers or digests."
            ),
        ),
    }
)

_SCRIPT_ROOTS = frozenset({"bin", "scripts", "tools"})
_CLI_STEMS = frozenset({"__main__", "cli"})
_LOG_METHODS = frozenset({"critical", "debug", "error", "exception", "info", "log", "warning"})
_SENSITIVE = re.compile(
    r"(?:^|_)(?:passwords?|passwd|secrets?|credentials?|api_?keys?|access_?keys?"
    r"|secret_?keys?|private_?keys?|auth_?tokens?|access_?tokens?|api_?tokens?)(?:_|$)"
)
_DESCRIPTOR = re.compile(
    r"_(?:name|type|id|field|label|header|url|path|file|env|var|pattern|regex|prefix"
    r"|suffix|len|length|size|hash|digest|kind|format|scheme|count|list|set|map|dict)s?$"
)


def _normalise(name: str) -> str:
    """Return a snake-cased, lower-case identifier."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _sensitive_name(name: str) -> bool:
    """Return whether an identifier names credential material, not metadata."""
    normalised = _normalise(name)
    return _DESCRIPTOR.search(normalised) is None and _SENSITIVE.search(normalised) is not None


def _production_python(item: TrackedFile, policy: AuditPolicy) -> bool:
    """Return whether one tracked file is in bounded Python library scope."""
    pure = PurePosixPath(item.path)
    return (
        item.text is not None
        and pure.suffix.lower() == ".py"
        and repository_path_under_roots(item.path, policy.source_roots)
        and not is_test_path(item.path, policy.test_roots)
        and pure.parts[0].casefold() not in _SCRIPT_ROOTS
        and pure.stem.casefold() not in _CLI_STEMS
        and not pure.stem.casefold().endswith("_cli")
    )


def _logging_imports(syntax: SyntaxNodes) -> tuple[frozenset[str], frozenset[str]]:
    """Return the names that imports give to ``logging`` and to its ``getLogger``."""
    modules = frozenset(
        alias.asname or "logging"
        for node in syntax.nodes(ast.Import)
        for alias in node.names
        if alias.name == "logging"
    )
    factories = frozenset(
        alias.asname or alias.name
        for node in syntax.nodes(ast.ImportFrom)
        if node.module == "logging"
        for alias in node.names
        if alias.name == "getLogger"
    )
    return modules, factories


def _logger_names(
    syntax: SyntaxNodes, modules: frozenset[str], factories: frozenset[str]
) -> frozenset[str]:
    """Return the names that an assignment binds to a logger."""
    pairs = [(target, node.value) for node in syntax.nodes(ast.Assign) for target in node.targets]
    pairs.extend(
        (node.target, node.value) for node in syntax.nodes(ast.AnnAssign) if node.value is not None
    )
    return frozenset(
        name
        for target, value in pairs
        for name in _logger_target_names(target, value, modules, factories)
    )


def _logger_target_names(
    target: ast.expr,
    value: ast.expr,
    modules: frozenset[str],
    factories: frozenset[str],
) -> frozenset[str]:
    """Return target names paired with import-bound ``getLogger`` calls."""
    if isinstance(value, ast.Call):
        function = value.func
        factory = isinstance(function, ast.Name) and function.id in factories
        module_factory = (
            isinstance(function, ast.Attribute)
            and isinstance(function.value, ast.Name)
            and function.value.id in modules
            and function.attr == "getLogger"
        )
        return bound_target_names(target) if factory or module_factory else frozenset()
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
    ):
        return frozenset(
            name
            for child_target, child_value in zip(target.elts, value.elts, strict=True)
            for name in _logger_target_names(child_target, child_value, modules, factories)
        )
    return frozenset()


def _credential_argument(call: ast.Call) -> bool:
    """Return whether a log argument directly contains a credential-named expression."""
    expressions = [*call.args, *(keyword.value for keyword in call.keywords)]
    return any(
        _sensitive_name(node.id if isinstance(node, ast.Name) else node.attr)
        for expression in expressions
        for node in ast.walk(expression)
        if isinstance(node, (ast.Name, ast.Attribute))
    )


def _log_lines(syntax: SyntaxNodes) -> tuple[tuple[int, str], ...]:
    """Return import-bound logging calls that carry credential-named expressions."""
    modules, factories = _logging_imports(syntax)
    if not modules and not factories:
        return ()
    loggers = _logger_names(syntax, modules, factories)
    findings: set[tuple[int, str]] = set()
    for node in syntax.nodes(ast.Call):
        if not isinstance(node.func, ast.Attribute):
            continue
        receiver = node.func.value
        bound = isinstance(receiver, ast.Name) and receiver.id in modules | loggers
        chained_module = (
            isinstance(receiver, ast.Call)
            and isinstance(receiver.func, ast.Attribute)
            and isinstance(receiver.func.value, ast.Name)
            and receiver.func.value.id in modules
            and receiver.func.attr == "getLogger"
        )
        chained_factory = (
            isinstance(receiver, ast.Call)
            and isinstance(receiver.func, ast.Name)
            and receiver.func.id in factories
        )
        if (
            (bound or chained_module or chained_factory)
            and node.func.attr in _LOG_METHODS
            and _credential_argument(node)
        ):
            findings.add((node.lineno, node.func.attr))
    return tuple(sorted(findings))


def operations_candidates(source: SourceFile, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return the operations candidates of one tracked Python file.

    Parameters
    ----------
    source : SourceFile
        The file. Only library code is in scope, no test, script or command.
    policy : AuditPolicy
        Repository policy with the source and test roots.

    Returns
    -------
    tuple[Candidate, ...]
        The candidates by line.
    """
    item = source.item
    if not _production_python(item, policy):
        return ()
    syntax = source.syntax
    if syntax is None:
        return ()
    findings: list[tuple[int, str, str, Confidence, str, str]] = []
    findings.extend(
        (
            line,
            "OP001-print-in-library-code",
            "print",
            "medium",
            RULE_GUIDANCE["OP001-print-in-library-code"].rationale,
            RULE_GUIDANCE["OP001-print-in-library-code"].verification,
        )
        for line in print_lines(syntax)
    )
    findings.extend(
        (
            line,
            "OP002-credential-in-log-call",
            method,
            "high",
            RULE_GUIDANCE["OP002-credential-in-log-call"].rationale,
            RULE_GUIDANCE["OP002-credential-in-log-call"].verification,
        )
        for line, method in _log_lines(syntax)
    )
    return tuple(
        Candidate.build(
            category="operations",
            rule_id=rule_id,
            anchor=TrackedBlobAnchor.build(item, line_start=line),
            symbol=symbol,
            evidence=source.line_evidence(line),
            confidence=confidence,
            rationale=rationale,
            verification=verification,
        )
        for line, rule_id, symbol, confidence, rationale, verification in sorted(findings)
    )


def scan_operations(inventory: GitInventory, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return bounded operations and observability review candidates."""
    return scan_files(inventory, FileFamily(partial(operations_candidates, policy=policy)))
