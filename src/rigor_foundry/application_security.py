# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — application-security candidate scanner
"""Collect bounded static application-security signals from tracked Python."""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .candidate_anchor import TrackedBlobAnchor
from .git_inventory import GitInventory
from .models import AuditPolicy, Candidate, Confidence
from .rule_families import FileFamily, scan_files
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "AS001-dynamic-code-execution": RuleGuidance(
            rationale=(
                "eval and exec run arbitrary code and turn any tainted argument into execution."
            ),
            verification=(
                "Trace the argument to a trusted literal or a validated allow-list; "
                "otherwise replace the call with an explicit parser, dispatch table, or "
                "sandboxed evaluator."
            ),
        ),
        "AS002-shell-command-execution": RuleGuidance(
            rationale=(
                "A shell command surface lets a tainted argument inject additional commands."
            ),
            verification=(
                "Pass an argument vector without a shell (shell=False, or subprocess "
                "with a list), or prove every interpolated value is a trusted constant."
            ),
        ),
        "AS003-unsafe-deserialization": RuleGuidance(
            rationale=(
                "pickle and the default yaml.load reconstruct arbitrary objects from their input."
            ),
            verification=(
                "Deserialize only trusted local data, or switch to a bounded safe format "
                "(yaml.safe_load, JSON, or a schema-validated parser) for any externally "
                "sourced bytes."
            ),
        ),
        "AS004-weak-hash-primitive": RuleGuidance(
            rationale=(
                "md5 and sha1 are not collision resistant and must not back a security decision."
            ),
            verification=(
                "Confirm the digest is a non-security checksum; otherwise move to "
                "SHA-256 or a keyed MAC and record why the primitive is acceptable."
            ),
        ),
        "AS005-insecure-temporary-file": RuleGuidance(
            rationale=(
                "tempfile.mktemp returns a name with a race between the check and the later open."
            ),
            verification=(
                "Use tempfile.mkstemp or NamedTemporaryFile, which create the file "
                "atomically with a bound descriptor."
            ),
        ),
        "AS012-disabled-tls-verification": RuleGuidance(
            rationale=(
                "verify=False disables certificate verification, so a network attacker "
                "can present any certificate and read or alter the traffic."
            ),
            verification=(
                "Restore verification (verify=True or a trusted CA bundle); if a "
                "self-signed host is truly required, pin its certificate instead of "
                "disabling verification."
            ),
        ),
        "AS013-insecure-ssl-context": RuleGuidance(
            rationale=(
                "ssl._create_unverified_context returns a context that accepts any "
                "certificate, so the peer is never authenticated."
            ),
            verification=(
                "Use ssl.create_default_context, or a context with an explicit trusted "
                "CA, so the peer certificate is verified."
            ),
        ),
    }
)


@dataclass(frozen=True)
class _Signal:
    """One classified application-security signal for a call node."""

    rule_id: str
    confidence: Confidence
    rationale: str
    verification: str


_DYNAMIC_EXEC = _Signal(
    rule_id="AS001-dynamic-code-execution",
    confidence="high",
    rationale=RULE_GUIDANCE["AS001-dynamic-code-execution"].rationale,
    verification=RULE_GUIDANCE["AS001-dynamic-code-execution"].verification,
)
_SHELL_EXEC = _Signal(
    rule_id="AS002-shell-command-execution",
    confidence="high",
    rationale=RULE_GUIDANCE["AS002-shell-command-execution"].rationale,
    verification=RULE_GUIDANCE["AS002-shell-command-execution"].verification,
)
_UNSAFE_DESERIALIZE = _Signal(
    rule_id="AS003-unsafe-deserialization",
    confidence="high",
    rationale=RULE_GUIDANCE["AS003-unsafe-deserialization"].rationale,
    verification=RULE_GUIDANCE["AS003-unsafe-deserialization"].verification,
)
_WEAK_HASH = _Signal(
    rule_id="AS004-weak-hash-primitive",
    confidence="low",
    rationale=RULE_GUIDANCE["AS004-weak-hash-primitive"].rationale,
    verification=RULE_GUIDANCE["AS004-weak-hash-primitive"].verification,
)
_INSECURE_TEMP = _Signal(
    rule_id="AS005-insecure-temporary-file",
    confidence="high",
    rationale=RULE_GUIDANCE["AS005-insecure-temporary-file"].rationale,
    verification=RULE_GUIDANCE["AS005-insecure-temporary-file"].verification,
)
_DISABLED_TLS = _Signal(
    rule_id="AS012-disabled-tls-verification",
    confidence="high",
    rationale=RULE_GUIDANCE["AS012-disabled-tls-verification"].rationale,
    verification=RULE_GUIDANCE["AS012-disabled-tls-verification"].verification,
)
_INSECURE_SSL = _Signal(
    rule_id="AS013-insecure-ssl-context",
    confidence="high",
    rationale=RULE_GUIDANCE["AS013-insecure-ssl-context"].rationale,
    verification=RULE_GUIDANCE["AS013-insecure-ssl-context"].verification,
)


def _call_target(node: ast.expr) -> str:
    """Return a readable dotted name for a call target expression."""
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    names.append(node.id if isinstance(node, ast.Name) else "<expr>")
    return ".".join(reversed(names))


def _has_shell_true(node: ast.Call) -> bool:
    """Return whether the call passes a literal ``shell=True`` keyword."""
    return any(
        keyword.arg == "shell"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in node.keywords
    )


def _has_verify_false(node: ast.Call) -> bool:
    """Return whether the call passes a literal ``verify=False`` keyword."""
    return any(
        keyword.arg == "verify"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in node.keywords
    )


# A call of ``module.name`` that is a signal by itself, whatever its arguments are.
_NAMED_CALLS: Final[Mapping[tuple[str, str], _Signal]] = MappingProxyType(
    {
        ("os", "system"): _SHELL_EXEC,
        ("os", "popen"): _SHELL_EXEC,
        ("pickle", "load"): _UNSAFE_DESERIALIZE,
        ("pickle", "loads"): _UNSAFE_DESERIALIZE,
        ("hashlib", "md5"): _WEAK_HASH,
        ("hashlib", "sha1"): _WEAK_HASH,
        ("tempfile", "mktemp"): _INSECURE_TEMP,
    }
)


def _classify(node: ast.Call) -> _Signal | None:
    """Return the application-security signal for one call node, if any."""
    func = node.func
    if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
        return _DYNAMIC_EXEC
    if node.keywords and _has_shell_true(node):
        return _SHELL_EXEC
    called = (
        (func.value.id, func.attr)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
        else ("", "")
    )
    if called in _NAMED_CALLS:
        return _NAMED_CALLS[called]
    if called == ("yaml", "load") and _is_unbounded_yaml(node):
        return _UNSAFE_DESERIALIZE
    if node.keywords and _has_verify_false(node):
        return _DISABLED_TLS
    return _INSECURE_SSL if called == ("ssl", "_create_unverified_context") else None


def _is_unbounded_yaml(node: ast.Call) -> bool:
    """Return whether a ``yaml.load`` call omits an explicit loader."""
    has_loader_keyword = any(keyword.arg == "Loader" for keyword in node.keywords)
    return len(node.args) < 2 and not has_loader_keyword


def application_security_candidates(source: SourceFile) -> tuple[Candidate, ...]:
    """Return the application-security candidates of one tracked Python file.

    Parameters
    ----------
    source : SourceFile
        The file. Every tracked Python file is in scope, tests too.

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
    for node in syntax.nodes(ast.Call):
        signal = _classify(node)
        if signal is not None:
            findings.append((node.lineno, signal, _call_target(node.func)))
    return tuple(
        Candidate.build(
            category="application-security",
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


def scan_application_security(
    inventory: GitInventory,
    policy: AuditPolicy,
) -> tuple[Candidate, ...]:
    """Return bounded application-security candidates for the tracked Python surface.

    Parameters
    ----------
    inventory : GitInventory
        Read-only tracked-content inventory of the repository.
    policy : AuditPolicy
        Repository audit policy (accepted for signature parity; every tracked
        Python file is in scope because security defects are not test-only).

    Returns
    -------
    tuple[Candidate, ...]
        Deterministic, anchored, needs-evidence candidates.
    """
    del policy
    return scan_files(inventory, FileFamily(application_security_candidates))
