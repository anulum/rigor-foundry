# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — evidence for the core rows of tier0-audit
"""What shows that a repository uses a practice of the core rows.

A pattern accepts the use of a tool: its call, its configuration or its import, never a
word like its name in a text. Ported from the ecosystem's reviewed reference checker and
made stricter here. The module stays AGPL-3.0-or-later like the rows that read it, by the
rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re

from .tier0_view import Tier0View, words_in_order

_INSTALLED_HYPOTHESIS = words_in_order(r"(?:\binstall|--with)\b", r"\bhypothesis\b")

PROPERTY_TOOL = (
    rf"\bhypothesis(?:\[[\w,-]+\])?\s*[<>=~!]=?\s*\d|{_INSTALLED_HYPOTHESIS}"
    r"|^[ \t]*(?:-\s+)?hypothesis\s*\\?$|(?-i:\bHYPOTHESIS_)|--hypothesis"
    r"|\bfrom\s+hypothesis[\w.]*\s+import\b|\bimport\s+hypothesis\b"
)
"""The hypothesis package in use, never the word ``hypothesis`` in a text."""

UNPINNED_PROPERTY_TOOL = r"[\"']hypothesis(?:\[[\w,-]+\])?[\"']"
"""The package without a version, which only ``pyproject.toml`` can tell from a word."""

MUTATION_NAME = r"(?<![A-Za-z])muta(?:nt|tion)"
"""Either word in the name of a repository's own mutation tool, never a ``permutation``."""

OWN_MUTATION_TOOL = rf"^(\.github|tools|scripts)/.*{MUTATION_NAME}"
"""A mutation tool or workflow of the repository, by its path."""

SANITIZER = (
    r"sanitizers?[\"']?\s*[=:]\s*(?:\[[^\[\]]*?|(?:-\s+\S+\s+){0,9}-\s+)?"
    r"[\"']?\b(address|leak|memory|thread|undefined)\b"
    r"|-fsanitize|\b[aut]b?san_with_fuzzer"
    r"|\b(Address|Leak|Memory|Thread|UndefinedBehavior)Sanitizer\b"
)
"""A sanitizer switched on by itself or in a YAML list, or the name of one.

A list is read to its own end or for ten entries, never on into the next one.
"""

_EVERY_WARNING = r"error(?:::Warning)?(?![\w:.-])"
"""The ``error`` action for every warning, never for one class, message or module."""

_WARNING_FILTERS = (
    r"filterwarnings\s*=[^\S\n]*+(?:\[\s*(?:(?:\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*')\s*,\s*)*[\"']"
    r"|(?:(?:(?!filterwarnings)[^\n])*+\n(?:[^\S\n]*+\n)*+[ \t]++)*)" + _EVERY_WARNING
)
"""That action by itself, in a TOML list of strings or on a line of an INI list.

An INI list is read up to the next setting of the same name, never from both. An empty
line does not end it, as pytest reads on behind one.
"""

WARNINGS_ARE_ERRORS = "|".join(
    (
        _WARNING_FILTERS,
        r"(?<![-\w])-W\s+[\"']?" + _EVERY_WARNING,
        words_in_order(r"\b(?:python[\d.]*|pytest)\s", "-W" + _EVERY_WARNING),
    )
)
"""Python or pytest told to raise on every warning; a compiler's ``-Werror`` is not enough."""

_NAMED_UNCERTAINTY = r"uncertainty\w*[\"']?[[:space:]]*[:=][[:space:]]*"
_MORE_THAN_ZERO = r"[-+]?[0-9.]*[1-9]"
_STATED_UNCERTAINTY = (
    (
        rf"{_NAMED_UNCERTAINTY}([\"']?{_MORE_THAN_ZERO}|[[{{]([^]}}[:space:]]|$))",
        ("json", "jsonl", "toml", "yaml", "yml"),
    ),
    ("(^|[,;\t])[\"']?\\w*uncertainty\\w*[\"']?([,;\t\r]|$)", ("csv", "tsv")),
    (r"\|[^|]*uncertainty[^|]*\|", ("md",)),
)
"""How a file of results states an uncertainty: a value, a column, or a column of a table."""

_CALCULATED_UNCERTAINTY = (
    rf"^[[:space:]]*([^[:space:]#/*%;][^#]*)?{_NAMED_UNCERTAINTY}"
    rf"({_MORE_THAN_ZERO}|[\"'][^\"']*[1-9]|[_(&*[{{]|[a-mo-su-z]"
    r"|n([^aiou]|a[^n]|i[^l]|o[^n]|u[^l])|t[^ob])"
)
"""A program that gives the field a value, never ``None``, ``null``, ``nan`` or a TODO."""

BENCHMARK_TOOL = (
    r"^[ \t]*criterion(?:\s*=\s*(?:\{|[\"'][\d^~=<>*])|\.workspace\s*=)"
    r"|^\[(?:[^\]\n]+\.)?criterion\]|\bcriterion::|asv\.conf"
)
"""Criterion as a Cargo dependency or in Rust code, or an asv configuration."""

NEXT_PYTHON = r"(?<![\d.v<])3\.16(?:(?!\.?\d)|\.0-?(?:a|b|rc))|allow-prereleases(?!\s*:\s*false)"
"""The next CPython by itself or as a prerelease, never the end of another version."""

_RUNNER_LABELS = r"(?:(?!runs-on:)[^\n])*"

ARM_RUNNER = (
    r"\bubuntu-(?:\d\d\.04|latest)-arm\b"
    rf"|runs-on:(?={_RUNNER_LABELS}\blinux\b){_RUNNER_LABELS}\barm64\b"
)
"""GitHub's own ARM64 runner, or a self-hosted one that is labelled Linux and ARM64."""

TEST_PATH = r"^(?>.*?(?<![^/\n])tests?/).*"
"""A path from its start past its first test directory, for the name that has to follow."""

_MINIMUM_RUST = re.compile(r"^rust-version[ \t]*=[ \t]*[\"'](\d++\.\d++)", re.MULTILINE)
"""The version line that a manifest declares, without its patch number."""

_RUST_TOOLCHAIN = re.compile(
    r"\b(?:cargo|rustc)[ \t]+\+|\brustup (?:run|default|override set)\b"
    r"|toolchain[\"']?[ \t]*[:=@]|\brust:",
    re.IGNORECASE,
)
"""What chooses the Rust version of a run; an installation alone chooses none."""

_VERSION = re.compile(r"(?<![\d.])(\d++\.\d++)(?:\.\d++)?(?![\d.])")
"""A version number with its first two parts as the group."""

_ARGUMENT = r"[ \t]+(?:-[\w-]|[$.{]|[\w.-]+/|src|test|tools|\S+$)"
"""What follows a program in a call, but not in a sentence that starts with its name."""

_BEFORE_A_PROGRAM = (
    r"(?:run:|&&|\|\||;|if|then|\$\(|-m"
    r"|(?:(?<![\w-])(?:npx|uvx)|(?:uv|poetry|pdm|hatch) run)(?:[ \t]+-\S+)*+)[ \t]*"
)
"""A step, a shell operator, ``python -m`` or a runner with its options."""


def runs_program(view: Tier0View, name: str) -> bool:
    """Return whether the repository calls a program or configures it.

    An entry in a list of dependencies installs a program that nothing has to run, and a
    text can name it. Neither is accepted. A line that holds the name alone is a call only
    under the tab of a Makefile or in a workflow; elsewhere it can be such an entry.

    Parameters
    ----------
    view : Tier0View
        The repository.
    name : str
        A pattern of the program's name.

    Returns
    -------
    bool
        True for a call, a hook, an action or a table of settings of the program.
    """
    uses = (
        rf"^[ \t]*(?:@|- )?{name}{_ARGUMENT}",
        rf"(?<!\\\n)^\t@?{name}$",
        rf"{_BEFORE_A_PROGRAM}{name}(?![\w-])",
        rf"/\.?bin/{name}(?![\w-])",
        rf"[\"']{name}(?:{_ARGUMENT}|[ \t]+[^\s\"']+[\"'])",
        rf"[\"'](?!name[\"'])[\w:.-]+[\"']:[ \t]*[\"']{name}[\"']",
        rf"run\(\s*[\"']{name}[\"']|\[\s*[\"']{name}[\"'],\s*[\"'][-./]",
        rf"^\[tool\.{name}|id: {name}|uses:[ \t]*[\w./-]*?\b{name}",
    )
    alone_in_a_step = rf"(?<!\\\n)^ +{name}$"
    return view.has(rf"\b{name}") and (
        view.has("|".join(uses)) or view.has(alone_in_a_step, view.wf)
    )


def runs_minimum_rust(view: Tier0View) -> bool:
    """Return whether a hosted run uses the lowest Rust version that a manifest declares.

    A call such as ``cargo +1.85.0 test``, a setting, an action or an image chooses the
    version; its installation alone does not. The words ``msrv`` and ``rust-version`` in a
    workflow count too.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool
        True when a manifest declares the version and a workflow, or a recipe that it runs
        through Make, uses it.
    """
    declared = {found[1] for found in _MINIMUM_RUST.finditer(view.cfg)}
    if not declared:
        return False
    used = (
        found[1]
        for line in view.wf.split("\n")
        if _RUST_TOOLCHAIN.search(line)
        for found in _VERSION.finditer(line)
    )
    return view.has(r"msrv|rust-version", view.wf) or not declared.isdisjoint(used)


def python_property_tests(view: Tier0View) -> bool:
    """Return whether the repository uses hypothesis."""
    return (
        view.has(PROPERTY_TOOL)
        or view.has(UNPINNED_PROPERTY_TOOL, view.pyproject)
        or view.file(TEST_PATH + "hypothesis")
    )


def rust_property_tests(view: Tier0View) -> bool:
    """Return whether the repository uses proptest."""
    return view.has(r"\bproptest\b")


def python_mutation_tests(view: Tier0View) -> bool:
    """Return whether the repository uses a Python mutation tool or has its own."""
    return view.has(r"mutmut|cosmic.?ray") or view.file(OWN_MUTATION_TOOL)


def rust_mutation_tests(view: Tier0View) -> bool:
    """Return whether the repository uses cargo-mutants or has its own mutation tool."""
    return view.has(r"cargo.?mutants") or view.file(OWN_MUTATION_TOOL)


def notebooks(view: Tier0View) -> bool:
    """Return whether the repository tracks a Jupyter notebook."""
    return view.file(r"\.ipynb$")


def fuzz_targets(view: Tier0View) -> bool:
    """Return whether the repository holds fuzz targets."""
    return view.file(r"(^|/)fuzz/") or view.has(r"atheris|cargo[- ]fuzz")


def benchmarks(view: Tier0View) -> bool:
    """Return whether the repository holds benchmarks."""
    return view.file(r"(^|/)bench(marks)?/") or view.has(BENCHMARK_TOOL)


def measured_uncertainty(view: Tier0View) -> bool:
    """Return whether a benchmark folder states an uncertainty and not only its name.

    An empty value, ``null`` and zero state none, and neither does the word in prose.
    """
    folders = (":(glob)**/bench/**", ":(glob)**/benchmarks/**")
    for pattern, kinds in _STATED_UNCERTAINTY:
        paths = (f"{folder}/*.{kind}" for folder in folders for kind in kinds)
        if view.tree(pattern, *paths, icase=True):
            return True
    results = (f":(exclude,glob)**/*.{kind}" for _, kinds in _STATED_UNCERTAINTY for kind in kinds)
    return view.tree(_CALCULATED_UNCERTAINTY, *folders, *results, icase=True)
