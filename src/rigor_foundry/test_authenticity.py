# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — test-authenticity candidate scanner
"""Collect static test-authenticity signals for evidence review."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final

from .candidate_anchor import TrackedBlobAnchor
from .git_inventory import GitInventory
from .language_capabilities import is_test_path
from .line_numbers import text_lines
from .models import AuditPolicy, Candidate, Confidence
from .python_syntax import SyntaxNodes
from .python_test_functions import collect_test_functions
from .rule_families import FileFamily, scan_files
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "TA001-test-double": RuleGuidance(
            rationale=(
                "A test double may replace the production boundary that the test claims to prove."
            ),
            verification=(
                "Trace the test from its public API, CLI, adapter, or workflow entry "
                "point; verify that the substituted object is an approved "
                "protocol-faithful external fixture and that the production adapter and "
                "validation path still execute."
            ),
        ),
        "TA002-synthetic-fixture": RuleGuidance(
            rationale=(
                "Synthetic naming can identify fixtures that do not represent a real contract."
            ),
            verification=(
                "Compare the fixture with the repository schema, external protocol, "
                "recorded artefact, or documented domain example and prove which "
                "production boundary consumes it."
            ),
        ),
        "TA003-skip-or-xfail": RuleGuidance(
            rationale="A conditional or ignored test can hide an unverified production path.",
            verification=(
                "Reproduce the dependency or hardware boundary, verify the gate is "
                "explicit and fail-closed, and identify the separate real integration "
                "job or evidence path that executes the contract."
            ),
        ),
        "TA004-coverage-exclusion": RuleGuidance(
            rationale="Coverage exclusions can conceal reachable error or integration paths.",
            verification=(
                "Prove the branch is structurally unreachable on every supported runtime "
                "or replace the exclusion with a real error-path or matrix test."
            ),
        ),
        "TA005-lint-suppression": RuleGuidance(
            rationale="A local suppression may hide a policy or security defect.",
            verification=(
                "Run the owning analyser without the suppression, establish the exact "
                "diagnostic, and verify a tracked, source-specific justification or "
                "remove the suppression."
            ),
        ),
        "TA006-type-suppression": RuleGuidance(
            rationale="A type suppression can hide a broken production or test contract.",
            verification=(
                "Run strict typing on the owning module, confirm the exact error code "
                "and external typing boundary, then replace the suppression or document "
                "the narrow tracked reason."
            ),
        ),
        "TA007-module-injection": RuleGuidance(
            rationale=(
                "Module injection can bypass import, packaging, or optional-dependency wiring."
            ),
            verification=(
                "Execute the real package or direct-script import path in a clean "
                "subprocess and prove the same packaging and dependency boundary without "
                "replacing module resolution."
            ),
        ),
        "TA008-coverage-bucket-name": RuleGuidance(
            rationale="The test owner name suggests a cross-module coverage bucket.",
            verification=(
                "Map every test to one production module or one named integration "
                "contract and split unrelated behaviours into their owning test surfaces."
            ),
        ),
        "TA010-smoke-only-test": RuleGuidance(
            rationale=(
                "The test exposes no local assertion, exception, or behavioural helper call."
            ),
            verification=(
                "Identify the observable production regression this test catches and add "
                "an explicit result, state, persistence, error, or integration contract."
            ),
        ),
        "TA011-private-production-surface": RuleGuidance(
            rationale="The test directly reaches an underscored first-party production surface.",
            verification=(
                "Run the behaviour through the public API, CLI, adapter, pipeline, or "
                "documented internal contract and prove that the private call is not "
                "bypassing that boundary."
            ),
        ),
        "TA009-unparseable-python-test": RuleGuidance(
            rationale="An unparseable tracked test cannot be structurally audited.",
            verification="Run the supported Python parser and repair or remove stale test code.",
        ),
    }
)


@dataclass(frozen=True)
class _TextRule:
    """One textual test-authenticity candidate rule.

    Every match of ``expression`` holds one of ``words``, in the case of the word or, when the
    expression ignores the case, in any. Words are found much faster than an expression.
    """

    rule_id: str
    words: tuple[str, ...]
    expression: re.Pattern[str]
    confidence: Confidence
    rationale: str
    verification: str

    def lines(self, source: SourceFile) -> tuple[int, ...]:
        """Return the numbers of the lines with a match, from 1."""
        text, lines = source.item.text or "", source.lines
        if self.expression.flags & re.IGNORECASE:
            text = text.casefold()
        present = [word for word in self.words if word in text]
        if present and self.expression.flags & re.IGNORECASE:
            lines = text_lines(text)
        numbers = {
            number
            for word in present
            for number, line in enumerate(lines, start=1)
            if word in line
        }
        return tuple(
            number
            for number in sorted(numbers)
            if self.expression.search(source.lines[number - 1])
        )


_TEST_DOUBLE_RULE = _TextRule(
    rule_id="TA001-test-double",
    words=(
        "mock",
        "Mock",
        "patch",
        "Patch",
        "spyOn",
        "vi.",
        "sinon.",
    ),
    expression=re.compile(
        r"(?:\bmonkeypatch\b|pytest\.MonkeyPatch|unittest\.mock|"
        r"\bMagicMock\b|\bMock\b|\bmocker\b|\bpatch\s*\(|"
        r"jest\.(?:mock|spyOn)|vi\.(?:mock|spyOn|fn|stubGlobal|useFakeTimers)|"
        r"sinon\.(?:mock|stub|spy)|mockall)"
    ),
    confidence="high",
    rationale=RULE_GUIDANCE["TA001-test-double"].rationale,
    verification=RULE_GUIDANCE["TA001-test-double"].verification,
)

_SYNTHETIC_RULE = _TextRule(
    rule_id="TA002-synthetic-fixture",
    words=(
        "fake",
        "mocked",
        "stub",
        "dummy",
        "toy",
    ),
    expression=re.compile(r"\b(?:fake|faker|mocked|stub|dummy|toy)[A-Za-z0-9_]*\b", re.IGNORECASE),
    confidence="medium",
    rationale=RULE_GUIDANCE["TA002-synthetic-fixture"].rationale,
    verification=RULE_GUIDANCE["TA002-synthetic-fixture"].verification,
)

_SKIP_RULE = _TextRule(
    rule_id="TA003-skip-or-xfail",
    words=(
        "skip",
        "Skip",
        "xfail",
        "#[ignore]",
        "@test_broken",
    ),
    expression=re.compile(
        r"(?:pytest\.mark\.(?:skip|skipif|xfail)|pytest\.(?:skip|xfail|importorskip)|"
        r"@unittest\.skip|\bskipTest\b|#\[ignore\]|@test_skip|@test_broken|"
        r"\b(?:describe|it|test)\.skip\s*\(|\bt\.Skip\s*\()"
    ),
    confidence="high",
    rationale=RULE_GUIDANCE["TA003-skip-or-xfail"].rationale,
    verification=RULE_GUIDANCE["TA003-skip-or-xfail"].verification,
)

_COVERAGE_RULE = _TextRule(
    rule_id="TA004-coverage-exclusion",
    words=(
        "no cover",
        "ignore",
        "lcov_excl",
    ),
    expression=re.compile(
        r"(?:pragma:\s*no cover|coverage:\s*ignore|istanbul\s+ignore|c8\s+ignore|lcov_excl)"
    ),
    confidence="high",
    rationale=RULE_GUIDANCE["TA004-coverage-exclusion"].rationale,
    verification=RULE_GUIDANCE["TA004-coverage-exclusion"].verification,
)

_LINT_RULE = _TextRule(
    rule_id="TA005-lint-suppression",
    words=(
        "noqa",
        "nosec",
        "eslint-",
    ),
    expression=re.compile(r"(?:#\s*noqa\b|eslint-disable|ruff:\s*noqa|#\s*nosec\b)"),
    confidence="medium",
    rationale=RULE_GUIDANCE["TA005-lint-suppression"].rationale,
    verification=RULE_GUIDANCE["TA005-lint-suppression"].verification,
)

_TYPE_RULE = _TextRule(
    rule_id="TA006-type-suppression",
    words=(
        "ignore",
        "@ts-expect",
    ),
    expression=re.compile(r"#\s*type:\s*ignore\b|@ts-ignore|@ts-expect-error"),
    confidence="medium",
    rationale=RULE_GUIDANCE["TA006-type-suppression"].rationale,
    verification=RULE_GUIDANCE["TA006-type-suppression"].verification,
)

_MODULE_INJECTION_RULE = _TextRule(
    rule_id="TA007-module-injection",
    words=(
        "sys.modules",
        "require.cache",
        "moduleNameMapper",
    ),
    expression=re.compile(r"(?:sys\.modules\s*\[|require\.cache|moduleNameMapper)"),
    confidence="high",
    rationale=RULE_GUIDANCE["TA007-module-injection"].rationale,
    verification=RULE_GUIDANCE["TA007-module-injection"].verification,
)

_TEXT_RULES = (
    _TEST_DOUBLE_RULE,
    _SYNTHETIC_RULE,
    _SKIP_RULE,
    _COVERAGE_RULE,
    _LINT_RULE,
    _TYPE_RULE,
    _MODULE_INJECTION_RULE,
)

_BUCKET_NAME = re.compile(
    r"(?:^test_(?:cov|coverage|batch|round\d+|misc|final|new_modules)|"
    r"(?:coverage_closure|final_gaps|remaining|coverage_100|_push)\.py$)"
)

_BEHAVIOURAL_CALLS = frozenset(
    {
        "approx",
        "raises",
        "warns",
        "fail",
        "assert_called",
        "assert_called_once",
        "assert_called_with",
        "assert_allclose",
        "assert_array_equal",
        "assert_equal",
    }
)


def text_rule_candidates(source: SourceFile, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return the candidates that the text and the name of one tracked file give.

    Parameters
    ----------
    source : SourceFile
        The file, of any language.
    policy : AuditPolicy
        Repository policy with the test roots.

    Returns
    -------
    tuple[Candidate, ...]
        Substitutes, skips, exclusions and suppressions, one candidate for each rule.
    """
    item = source.item
    if item.text is None:
        return ()
    is_test = is_test_path(item.path, policy.test_roots)
    suffix = PurePosixPath(item.path).suffix.lower()
    candidates: list[Candidate] = []
    for rule in _TEXT_RULES:
        global_rule = rule in {_COVERAGE_RULE, _LINT_RULE, _TYPE_RULE}
        rust_ignore = rule is _SKIP_RULE and suffix == ".rs"
        if not is_test and not global_rule and not rust_ignore:
            continue
        matches = rule.lines(source)
        if not matches:
            continue
        line = matches[0]
        candidates.append(
            Candidate.build(
                category="test-authenticity",
                rule_id=rule.rule_id,
                anchor=TrackedBlobAnchor.build(item, line_start=line),
                symbol=f"occurrences={len(matches)}",
                evidence=f"{source.line_evidence(line)}; occurrences={len(matches)}",
                confidence=rule.confidence,
                rationale=rule.rationale,
                verification=rule.verification,
            )
        )
    if is_test and _BUCKET_NAME.search(PurePosixPath(item.path).name):
        candidates.append(
            Candidate.build(
                category="test-authenticity",
                rule_id="TA008-coverage-bucket-name",
                anchor=TrackedBlobAnchor.build(item, line_start=1),
                symbol=PurePosixPath(item.path).stem,
                evidence=PurePosixPath(item.path).name,
                confidence="high",
                rationale=RULE_GUIDANCE["TA008-coverage-bucket-name"].rationale,
                verification=RULE_GUIDANCE["TA008-coverage-bucket-name"].verification,
            )
        )
    return tuple(candidates)


def _call_name(node: ast.expr) -> str:
    """Return the final name component of one call target."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _has_behavioural_contract(
    syntax: SyntaxNodes, function: ast.FunctionDef | ast.AsyncFunctionDef
) -> bool:
    """Return whether one test body contains a local observable contract."""
    if syntax.below(function, ast.Assert):
        return True
    names = (_call_name(call.func) for call in syntax.below(function, ast.Call))
    return any(
        name in _BEHAVIOURAL_CALLS or name.startswith(("assert_", "_assert")) for name in names
    )


def _production_import_aliases(syntax: SyntaxNodes, packages: frozenset[str]) -> frozenset[str]:
    """Return local names bound to first-party production modules."""
    aliases: set[str] = set()
    for node in syntax.nodes(ast.Import):
        for alias in node.names:
            if alias.name.split(".", maxsplit=1)[0] in packages:
                aliases.add(alias.asname or alias.name.split(".", maxsplit=1)[0])
    return frozenset(aliases)


def _is_private(name: str) -> bool:
    """Return whether a name has one leading underscore, which marks it as private."""
    return name.startswith("_") and not name.startswith("__")


def _private_surface_nodes(
    syntax: SyntaxNodes,
    packages: frozenset[str],
) -> tuple[tuple[int, str], ...]:
    """Return private first-party import or attribute locations."""
    findings = {
        (node.lineno, alias.name)
        for node in syntax.nodes(ast.ImportFrom)
        if node.module is not None and node.module.split(".", maxsplit=1)[0] in packages
        for alias in node.names
        if _is_private(alias.name)
    }
    if module_aliases := _production_import_aliases(syntax, packages):
        findings.update(
            (node.lineno, f"{node.value.id}.{node.attr}")
            for node in syntax.nodes(ast.Attribute)
            if isinstance(node.value, ast.Name)
            and node.value.id in module_aliases
            and _is_private(node.attr)
        )
    return tuple(sorted(findings))


def python_test_candidates(
    source: SourceFile,
    policy: AuditPolicy,
    packages: frozenset[str],
) -> tuple[Candidate, ...]:
    """Return the candidates that the syntax of one tracked Python test gives.

    Parameters
    ----------
    source : SourceFile
        The file. Only a file below the test roots is in scope.
    policy : AuditPolicy
        Repository policy with the test roots.
    packages : frozenset[str]
        Names of the first-party packages, from :func:`first_party_packages`.

    Returns
    -------
    tuple[Candidate, ...]
        Tests without an observable contract and the use of private production names, or the
        one candidate of a file that does not parse.
    """
    item = source.item
    if not is_test_path(item.path, policy.test_roots):
        return ()
    error = source.syntax_error
    if error is not None:
        line = error.lineno if error.lineno is not None and error.lineno > 0 else 1
        return (
            Candidate.build(
                category="test-authenticity",
                rule_id="TA009-unparseable-python-test",
                anchor=TrackedBlobAnchor.build(item, line_start=line),
                symbol="",
                evidence=str(error.msg),
                confidence="high",
                rationale=RULE_GUIDANCE["TA009-unparseable-python-test"].rationale,
                verification=RULE_GUIDANCE["TA009-unparseable-python-test"].verification,
            ),
        )
    syntax = source.syntax
    if syntax is None:
        return ()
    candidates: list[Candidate] = []
    for function in collect_test_functions(syntax.tree):
        if _has_behavioural_contract(syntax, function):
            continue
        candidates.append(
            Candidate.build(
                category="test-authenticity",
                rule_id="TA010-smoke-only-test",
                anchor=TrackedBlobAnchor.build(
                    item,
                    line_start=function.lineno,
                    line_end=function.end_lineno or function.lineno,
                ),
                symbol=function.name,
                evidence=f"{source.line_evidence(function.lineno)}; occurrences=1",
                confidence="medium",
                rationale=RULE_GUIDANCE["TA010-smoke-only-test"].rationale,
                verification=RULE_GUIDANCE["TA010-smoke-only-test"].verification,
            )
        )
    private_nodes = _private_surface_nodes(syntax, packages)
    if private_nodes:
        line, symbol = private_nodes[0]
        candidates.append(
            Candidate.build(
                category="test-authenticity",
                rule_id="TA011-private-production-surface",
                anchor=TrackedBlobAnchor.build(item, line_start=line),
                symbol=f"{symbol}; occurrences={len(private_nodes)}",
                evidence=f"{source.line_evidence(line)}; occurrences={len(private_nodes)}",
                confidence="high",
                rationale=RULE_GUIDANCE["TA011-private-production-surface"].rationale,
                verification=RULE_GUIDANCE["TA011-private-production-surface"].verification,
            )
        )
    return tuple(candidates)


def first_party_packages(inventory: GitInventory, policy: AuditPolicy) -> frozenset[str]:
    """Return configured or source-root-derived first-party package names.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.
    policy : AuditPolicy
        Repository policy, whose production packages take precedence.

    Returns
    -------
    frozenset[str]
        The configured packages, or the folders below ``src`` that hold Python.
    """
    if policy.production_packages:
        return frozenset(policy.production_packages)
    packages: set[str] = set()
    for item in inventory.files:
        pure = PurePosixPath(item.path)
        if len(pure.parts) >= 3 and pure.parts[0] == "src" and pure.parts[-1].endswith(".py"):
            packages.add(pure.parts[1])
    return frozenset(packages)


def scan_test_authenticity(
    inventory: GitInventory,
    policy: AuditPolicy,
) -> tuple[Candidate, ...]:
    """Return test-authenticity candidates for one tracked inventory.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.
    policy : AuditPolicy
        Repository-local roots and package configuration.

    Returns
    -------
    tuple[Candidate, ...]
        Static signals requiring production-boundary verification.

    """
    judge = partial(
        python_test_candidates, policy=policy, packages=first_party_packages(inventory, policy)
    )
    return scan_files(
        inventory,
        FileFamily(partial(text_rule_candidates, policy=policy)),
        FileFamily(judge),
    )
