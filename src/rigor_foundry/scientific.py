# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — scientific and numerical correctness candidate scanner
"""Collect bounded floating-point and stochastic-test review signals."""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from types import MappingProxyType
from typing import Final, Literal

from .candidate_anchor import TrackedBlobAnchor
from .git_inventory import GitInventory
from .language_capabilities import is_test_path
from .models import AuditPolicy, Candidate
from .python_syntax import SyntaxNodes
from .python_test_functions import collect_test_functions
from .rule_families import FileFamily, scan_files
from .rule_guidance import RuleGuidance
from .source_file import SourceFile

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "SN001-exact-float-equality-in-test": RuleGuidance(
            rationale=(
                "A test compares a direct floating-point literal with exact equality, "
                "which can hide representation or tolerance assumptions."
            ),
            verification=(
                "Use a justified absolute/relative tolerance or prove exact binary "
                "identity is intended."
            ),
        ),
        "SN002-unseeded-stochastic-test": RuleGuidance(
            rationale=(
                "A supported stochastic API is used before deterministic local seeding, "
                "so repeated test outcomes may consume different samples."
            ),
            verification=(
                "Seed before the first draw or construct the local generator with a "
                "seed, then verify deterministic replay."
            ),
        ),
    }
)

_STOCHASTIC_MODULES = frozenset({"numpy", "numpy.random", "random"})
_Framework = Literal["random", "numpy"]
_Kind = Literal["draw", "seed", "constructor"]
# Every function of the shared generator of ``random`` and of ``numpy.random`` that draws.
_RANDOM_DRAWS = (
    "betavariate binomialvariate choice choices expovariate gammavariate gauss getrandbits "
    "lognormvariate normalvariate paretovariate randbytes randint random randrange sample "
    "shuffle triangular uniform vonmisesvariate weibullvariate"
)
_NUMPY_DRAWS = (
    "beta binomial bytes chisquare choice dirichlet exponential f gamma geometric gumbel "
    "hypergeometric laplace logistic lognormal logseries multinomial multivariate_normal "
    "negative_binomial noncentral_chisquare noncentral_f normal pareto permutation poisson "
    "power rand randint randn random random_integers random_sample ranf rayleigh sample "
    "shuffle standard_cauchy standard_exponential standard_gamma standard_normal standard_t "
    "triangular uniform vonmises wald weibull zipf"
)
_FUNCTIONS: Final[Mapping[_Framework, Mapping[str, _Kind]]] = MappingProxyType(
    {
        "random": MappingProxyType(
            {
                **dict.fromkeys(_RANDOM_DRAWS.split(), "draw"),
                "seed": "seed",
                "Random": "constructor",
            }
        ),
        "numpy": MappingProxyType(
            {
                **dict.fromkeys(_NUMPY_DRAWS.split(), "draw"),
                "seed": "seed",
                "default_rng": "constructor",
                "RandomState": "constructor",
            }
        ),
    }
)


@dataclass(frozen=True)
class _Aliases:
    """The names that imports give to stochastic modules and functions."""

    random_modules: frozenset[str]
    numpy_modules: frozenset[str]
    numpy_random_modules: frozenset[str]
    functions: Mapping[str, tuple[_Framework, _Kind]]


def _imports_stochastic_api(syntax: SyntaxNodes) -> bool:
    """Return whether any import of the file names a supported stochastic module."""
    return any(
        alias.name in _STOCHASTIC_MODULES
        for node in syntax.nodes(ast.Import)
        for alias in node.names
    ) or any(node.module in _STOCHASTIC_MODULES for node in syntax.nodes(ast.ImportFrom))


def _bound_functions(
    imports: Sequence[ast.Import | ast.ImportFrom],
) -> dict[str, tuple[_Framework, _Kind]]:
    """Return the stochastic functions by the names they got, the last import for each name."""
    frameworks: dict[str | None, _Framework] = {"random": "random", "numpy.random": "numpy"}
    return {
        alias.asname or alias.name: (framework, kind)
        for node in imports
        if isinstance(node, ast.ImportFrom)
        and (framework := frameworks.get(node.module)) is not None
        for alias in node.names
        if (kind := _FUNCTIONS[framework].get(alias.name)) is not None
    }


def _aliases(imports: Sequence[ast.Import | ast.ImportFrom]) -> _Aliases:
    """Resolve explicit stochastic imports to the names that they bind."""
    random_modules: set[str] = set()
    numpy_modules: set[str] = set()
    numpy_random_modules: set[str] = set()
    for node in imports:
        for alias in node.names:
            if isinstance(node, ast.ImportFrom):
                if node.module == "numpy" and alias.name == "random":
                    numpy_random_modules.add(alias.asname or "random")
            elif alias.name == "random":
                random_modules.add(alias.asname or "random")
            elif alias.name == "numpy.random" and alias.asname:
                numpy_random_modules.add(alias.asname)
            elif alias.name in {"numpy", "numpy.random"}:
                numpy_modules.add(alias.asname or "numpy")
    return _Aliases(
        frozenset(random_modules),
        frozenset(numpy_modules),
        frozenset(numpy_random_modules),
        MappingProxyType(_bound_functions(imports)),
    )


def _parts(node: ast.expr) -> tuple[str, ...]:
    """Return a simple dotted name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return tuple(reversed((*parts, node.id))) if isinstance(node, ast.Name) else ()


def _binding(call: ast.Call, aliases: _Aliases) -> tuple[_Framework, _Kind] | None:
    """Return the imported stochastic API bound to one call."""
    parts = _parts(call.func)
    if len(parts) == 1:
        return aliases.functions.get(parts[0])
    framework: _Framework | None = None
    if len(parts) == 2 and parts[0] in aliases.random_modules:
        framework = "random"
    elif (len(parts) == 2 and parts[0] in aliases.numpy_random_modules) or (
        len(parts) == 3 and parts[0] in aliases.numpy_modules and parts[1] == "random"
    ):
        framework = "numpy"
    if framework is None:
        return None
    kind = _FUNCTIONS[framework].get(parts[-1])
    return None if kind is None else (framework, kind)


def _explicit_seed(call: ast.Call) -> bool:
    """Return whether the call's actual seed parameter is present and non-None."""
    values = list(call.args[:1])
    if not values:
        values.extend(
            keyword.value for keyword in call.keywords if keyword.arg in {"a", "seed", "x"}
        )
    if not values:
        return False
    value = values[0]
    return not (isinstance(value, ast.Constant) and value.value is None)


def _unseeded_lines(nodes: Sequence[ast.Call], aliases: _Aliases) -> tuple[int, ...]:
    calls = sorted(nodes, key=lambda node: (node.lineno, node.col_offset))
    seeded: set[_Framework] = set()
    findings: set[int] = set()
    for call in calls:
        binding = _binding(call, aliases)
        if binding is None:
            continue
        framework, kind = binding
        if kind == "seed" and _explicit_seed(call):
            seeded.add(framework)
        elif (kind == "constructor" and not _explicit_seed(call)) or (
            kind == "draw" and framework not in seeded
        ):
            findings.add(call.lineno)
    return tuple(sorted(findings))


def _float_literal(node: ast.expr) -> bool:
    return (isinstance(node, ast.Constant) and isinstance(node.value, float)) or (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, float)
    )


def _approximation(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Call)
        and bool(parts := _parts(node.func))
        and parts[-1] in {"approx", "isclose"}
    )


def _exact_float_lines(comparisons: Sequence[ast.Compare]) -> tuple[int, ...]:
    lines: set[int] = set()
    for node in comparisons:
        operands = (node.left, *node.comparators)
        if any(
            isinstance(op, (ast.Eq, ast.NotEq))
            and (_float_literal(left) or _float_literal(right))
            and not (_approximation(left) or _approximation(right))
            for left, op, right in zip(operands[:-1], node.ops, operands[1:], strict=True)
        ):
            lines.add(node.lineno)
    return tuple(sorted(lines))


def scientific_candidates(source: SourceFile, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return the numerical-correctness candidates of one tracked Python test.

    Parameters
    ----------
    source : SourceFile
        The file. Only a file below the test roots is in scope.
    policy : AuditPolicy
        Repository policy with the test roots.

    Returns
    -------
    tuple[Candidate, ...]
        The candidates by line.
    """
    item = source.item
    if not is_test_path(item.path, policy.test_roots):
        return ()
    syntax = source.syntax
    if syntax is None:
        return ()
    stochastic = _imports_stochastic_api(syntax)
    shared = [node for node in syntax.tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    shared_aliases = _aliases(shared)
    findings: list[tuple[int, str, str, int, str, str]] = []
    for function in collect_test_functions(syntax.tree):
        exact = _exact_float_lines(syntax.below(function, ast.Compare))
        if exact:
            findings.append(
                (
                    exact[0],
                    "SN001-exact-float-equality-in-test",
                    function.name,
                    len(exact),
                    RULE_GUIDANCE["SN001-exact-float-equality-in-test"].rationale,
                    RULE_GUIDANCE["SN001-exact-float-equality-in-test"].verification,
                )
            )
        unseeded: tuple[int, ...] = ()
        if stochastic:
            own: tuple[ast.Import | ast.ImportFrom, ...] = (
                *syntax.below(function, ast.Import),
                *syntax.below(function, ast.ImportFrom),
            )
            aliases = _aliases([*shared, *own]) if own else shared_aliases
            unseeded = _unseeded_lines(syntax.below(function, ast.Call), aliases)
        if unseeded:
            findings.append(
                (
                    unseeded[0],
                    "SN002-unseeded-stochastic-test",
                    function.name,
                    len(unseeded),
                    RULE_GUIDANCE["SN002-unseeded-stochastic-test"].rationale,
                    RULE_GUIDANCE["SN002-unseeded-stochastic-test"].verification,
                )
            )
    return tuple(
        Candidate.build(
            category="scientific",
            rule_id=rule_id,
            anchor=TrackedBlobAnchor.build(item, line_start=line),
            symbol=symbol,
            evidence=f"{source.line_evidence(line)}; occurrences={count}",
            confidence="high",
            rationale=rationale,
            verification=verification,
        )
        for line, rule_id, symbol, count, rationale, verification in sorted(findings)
    )


def scan_scientific(inventory: GitInventory, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return bounded scientific/numerical correctness review candidates."""
    return scan_files(inventory, FileFamily(partial(scientific_candidates, policy=policy)))
