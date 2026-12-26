# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the committed, reviewed rules every public surface is held to
"""Load RIGOR's own public-surface policy and apply it to a repository's committed bytes.

The policy is a file committed in RIGOR, ``public_surface_policy.json``, whose
SHA-256 is pinned below by the same commit: changing a rule or an exception is a
reviewed RIGOR change, never a caller's input.

Each rule is a POSIX extended regular expression that Git evaluates over every
tracked file's committed bytes, as text and without entering submodules, so a
pathological expression runs in Git's engine. Rules use only the subset of the
syntax on which Git's engine and Python's agree, which this module checks when it
reads the policy.

Every tracked file is read, binary or not: a NUL never hides a line.

An exception is an exact string, never an expression, scoped to a repository,
by its name as the audit gives it and without regard to case as GitHub compares
names, and to paths, with its reason, the reading that admitted it and its state.
Each match of a rule is judged on its own. A literal exception covers a match
only when one occurrence of its text contains the whole match, so a literal token
never covers a longer token that begins with it. An exception explicitly marked
as a namespace prefix, whose text ends with ``-``, covers a match when an
occurrence of its text contains the match's first character: the standards
prefix covers the numbers that follow it, never a longer namespace that ends
with it. A line is excepted when every match on it is.

Git's engine runs in the C locale, on bytes. Python judges the exceptions on the
same committed bytes of the line, read one character per byte and compiled with
ASCII classes and case folding, so its word boundaries and classes are Git's: a
character outside ASCII never joins a word, and a match Git sees is never hidden
from Python. A line Python does not match at all is never excepted.

An exception still ``pending`` a decision excepts its lines, but each line it
alone excepts is reported as pending, never silently admitted. An exception of
the badge rule must be one complete Markdown badge whose image is served by a
verifier's badge route, so no prefix can admit a badge another server shows.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from typing import Final

from .tier0_repository import CommittedTree

PUBLIC_SURFACE_POLICY_SCHEMA: Final = "rigor.standards.public-surface-policy.v1"
PUBLIC_SURFACE_POLICY_RESOURCE: Final = "public_surface_policy.json"
PUBLIC_SURFACE_POLICY_SHA256: Final = (
    "098874fc9cdce8c7093eb53cf336564ee17fbad2c3d8f9ad9d3bdcb44e10339d"
)

_RULE_ID: Final = re.compile(r"[a-z][a-z0-9-]{2,63}")
_REVIEW: Final = re.compile(r"REVIEW_[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z")
_REPOSITORY: Final = re.compile(r"[A-Za-z0-9_.-]+")
# Escapes both engines read alike; every other backslash sequence is refused.
_ESCAPED: Final = frozenset(r"b.()[]{}|*+?\/^$-")
_STATES: Final = frozenset({"admitted", "pending"})
BADGE_RULE: Final = "self-asserted-conformance-badge"
# The badge routes of verifiers that check what their badge shows.
_VERIFIER_BADGE: Final = re.compile(
    r"!\[[^\]\n]*\]\((?:https://(?:www\.)?bestpractices\.dev/projects/[0-9]+/badge"
    r"|https://api\.(?:securityscorecards|scorecard)\.dev/projects/github\.com/"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/badge)\)"
)
_UNPORTABLE: Final = ("(?", "[:", "[=", "[.", "*?", "+?", "??", "}?", "*+", "++", "?+", "}+")


def named_path(path: str) -> dict[str, str]:
    """Return a tracked path for a report: as text, or as the hexadecimal of its bytes.

    Parameters
    ----------
    path : str
        A path as the committed tree names it, losslessly.

    Returns
    -------
    dict[str, str]
        ``{"path": path}`` when the path is UTF-8, else ``{"path_bytes": hex}``, so
        two different paths never read alike in a report.
    """
    try:
        path.encode()
    except UnicodeEncodeError:
        return {"path_bytes": os.fsencode(path).hex()}
    return {"path": path}


class SurfacePolicyError(ValueError):
    """A public-surface policy that is malformed, unportable or not the pinned one."""


@dataclass(frozen=True)
class SurfaceRule:
    """One refusal rule, with the expression both engines evaluate."""

    rule_id: str
    description: str
    pattern: str
    ignore_case: bool
    compiled: re.Pattern[str] = field(compare=False, repr=False)


@dataclass(frozen=True)
class SurfaceException:
    """An exact string a rule admits in one repository's paths, and why."""

    rule_id: str
    repository: str
    text: str
    paths: tuple[str, ...]
    reason: str
    review: str
    state: str
    prefix: bool

    def applies(self, repository: str, path: str) -> bool:
        """Return whether the exception covers a path of a repository.

        Parameters
        ----------
        repository : str
            The audited repository's name.
        path : str
            A tracked file's path.

        Returns
        -------
        bool
            Whether the repository is the exception's, compared without regard
            to case, or it names every repository, and a scope is ``*``, the
            exact path, or a directory ending with ``/`` that holds the path.
        """
        if self.repository != "*" and self.repository.casefold() != repository.casefold():
            return False
        return any(
            scope in ("*", path) or (scope.endswith("/") and path.startswith(scope))
            for scope in self.paths
        )


@dataclass(frozen=True)
class SurfacePolicy:
    """The parsed policy and the SHA-256 of its bytes."""

    sha256: str
    rules: tuple[SurfaceRule, ...]
    exceptions: tuple[SurfaceException, ...]


@dataclass(frozen=True)
class SurfaceFinding:
    """A tracked line a rule refuses; the matched text is never reported."""

    rule_id: str
    path: str
    line: int
    pending: bool = False

    def to_dict(self) -> dict[str, object]:
        """Return the finding, or the pending exception, as ``rigor.standards.v1`` shows it.

        A path whose bytes are not UTF-8 is reported as the hexadecimal of its bytes, so
        two paths never read alike.
        """
        return {"rule": self.rule_id, **named_path(self.path), "line": self.line}


def _unportable(pattern: str) -> str | None:
    """Return why an expression is outside the shared subset, or ``None`` when inside it."""
    if not pattern.isascii() or not pattern.isprintable():
        return "it must be printable ASCII"
    if any(token in pattern for token in _UNPORTABLE):
        return "it uses a construct only one engine reads"
    unescaped = pattern.replace("\\\\", "")
    escapes = re.findall(r"\\(.)", unescaped)
    if any(escaped not in _ESCAPED for escaped in escapes) or unescaped.endswith("\\"):
        return "it uses an escape only one engine reads"
    return None


def _text(value: object, name: str) -> str:
    """Return a non-blank string field, or refuse it."""
    if not isinstance(value, str) or not value.strip():
        raise SurfacePolicyError(f"{name} must be a non-blank string")
    return value


def _fields(item: object, names: frozenset[str], what: str) -> Mapping[str, object]:
    """Return an object with exactly the named fields, or refuse it."""
    if not isinstance(item, dict) or set(item) != names:
        raise SurfacePolicyError(f"each {what} must be an object with exactly {sorted(names)}")
    return item


def _rule(item: object) -> SurfaceRule:
    """Return one validated rule."""
    raw = _fields(item, frozenset({"id", "description", "pattern", "ignore_case"}), "rule")
    rule_id = _text(raw["id"], "a rule id")
    if _RULE_ID.fullmatch(rule_id) is None:
        raise SurfacePolicyError(f"rule id {rule_id!r} is not a lower-case slug")
    pattern = _text(raw["pattern"], f"rule {rule_id}'s pattern")
    problem = _unportable(pattern)
    ignore_case = raw["ignore_case"]
    if not isinstance(ignore_case, bool):
        raise SurfacePolicyError(f"rule {rule_id}'s ignore_case must be true or false")
    try:
        compiled = re.compile(pattern, re.ASCII | (re.IGNORECASE if ignore_case else 0))
    except re.error as error:
        problem = problem or f"it does not compile: {error}"
        raise SurfacePolicyError(f"rule {rule_id}'s pattern is refused: {problem}") from error
    if problem is None and compiled.search("") is not None:
        problem = "it matches the empty line"
    if problem is not None:
        raise SurfacePolicyError(f"rule {rule_id}'s pattern is refused: {problem}")
    description = _text(raw["description"], f"rule {rule_id}'s description")
    return SurfaceRule(rule_id, description, pattern, ignore_case, compiled)


def _exception(item: object, rules: frozenset[str]) -> SurfaceException:
    """Return one validated exception for a known rule."""
    names = frozenset(
        {"rule", "repository", "text", "paths", "reason", "review", "state", "prefix"}
    )
    raw = _fields(item, names, "exception")
    rule_id = _text(raw["rule"], "an exception's rule")
    if rule_id not in rules:
        raise SurfacePolicyError(f"an exception names the unknown rule {rule_id!r}")
    repository = _text(raw["repository"], "an exception's repository")
    if repository != "*" and _REPOSITORY.fullmatch(repository) is None:
        raise SurfacePolicyError(f"exception repository {repository!r} is not * or a name")
    paths = raw["paths"]
    if not isinstance(paths, list) or not paths:
        raise SurfacePolicyError("an exception's paths must be a non-empty list")
    for path in paths:
        scope = _text(path, "an exception's path")
        if scope.startswith("/") or ".." in scope.split("/") or "\\" in scope:
            raise SurfacePolicyError(f"exception path {scope!r} is not a relative tree path")
    review = _text(raw["review"], "an exception's review")
    if _REVIEW.fullmatch(review) is None:
        raise SurfacePolicyError(f"exception review {review!r} does not name a reading")
    state = raw["state"]
    if not isinstance(state, str) or state not in _STATES:
        raise SurfacePolicyError(f"exception state {state!r} is not admitted or pending")
    text = _text(raw["text"], "an exception's text")
    prefix = raw["prefix"]
    if not isinstance(prefix, bool) or (prefix and not text.endswith("-")):
        raise SurfacePolicyError("an exception's prefix is true only for a text ending with -")
    if rule_id == BADGE_RULE and _VERIFIER_BADGE.fullmatch(text) is None:
        raise SurfacePolicyError("a badge exception must be one whole badge on a verifier's route")
    return SurfaceException(
        rule_id,
        repository,
        text,
        tuple(paths),
        _text(raw["reason"], "an exception's reason"),
        review,
        str(state),
        prefix,
    )


def parse_surface_policy(data: bytes, *, expected_sha256: str | None) -> SurfacePolicy:
    """Return a validated public-surface policy.

    Parameters
    ----------
    data : bytes
        The policy's bytes.
    expected_sha256 : str | None
        The SHA-256 the bytes must have, or ``None`` to read a policy that is not
        the pinned one, as tests of the rules themselves do.

    Returns
    -------
    SurfacePolicy
        The rules, in the file's order, and the exceptions.

    Raises
    ------
    SurfacePolicyError
        When the bytes do not have the expected digest, are not a policy of the
        schema, repeat a rule id, or hold a rule or exception that is malformed or
        whose expression is outside the subset both engines read alike.
    """
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise SurfacePolicyError(f"the public-surface policy has sha256 {digest}, not the pin")
    try:
        document = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SurfacePolicyError(f"the public-surface policy is not JSON: {error}") from error
    raw = _fields(
        document, frozenset({"schema_version", "rules", "exceptions"}), "public-surface policy"
    )
    if raw["schema_version"] != PUBLIC_SURFACE_POLICY_SCHEMA:
        raise SurfacePolicyError(f"the policy schema must be {PUBLIC_SURFACE_POLICY_SCHEMA}")
    rules_raw, exceptions_raw = raw["rules"], raw["exceptions"]
    if not isinstance(rules_raw, list) or not rules_raw or not isinstance(exceptions_raw, list):
        raise SurfacePolicyError("rules must be a non-empty list and exceptions a list")
    rules = tuple(_rule(item) for item in rules_raw)
    ids = [rule.rule_id for rule in rules]
    if len(set(ids)) != len(ids):
        raise SurfacePolicyError("a rule id is repeated")
    exceptions = tuple(_exception(item, frozenset(ids)) for item in exceptions_raw)
    return SurfacePolicy(digest, rules, exceptions)


def packaged_surface_policy() -> SurfacePolicy:
    """Return the policy committed in RIGOR, held to its pinned digest.

    Returns
    -------
    SurfacePolicy
        The packaged policy.

    Raises
    ------
    SurfacePolicyError
        When the packaged bytes are not the pinned ones or are malformed.
    """
    data = resources.files("rigor_foundry").joinpath(PUBLIC_SURFACE_POLICY_RESOURCE).read_bytes()
    return parse_surface_policy(data, expected_sha256=PUBLIC_SURFACE_POLICY_SHA256)


def _bytewise(data: bytes) -> str:
    """Return bytes as text of one character per byte, as Git's C-locale engine reads them."""
    return data.decode("latin-1")


def _excepted(rule: SurfaceRule, text: str, exceptions: list[SurfaceException]) -> bool:
    """Return whether an exception's occurrence covers every match on a line.

    A literal occurrence must contain the whole match; a namespace prefix only its start.
    """
    matches = list(rule.compiled.finditer(text))
    if not exceptions or not matches:
        return False
    spans = [
        (found.start(), found.end(), item.prefix)
        for item in exceptions
        for found in re.finditer(re.escape(_bytewise(item.text.encode())), text)
    ]
    return all(
        any(
            start <= match.start() < end and (prefix or match.end() <= end)
            for start, end, prefix in spans
        )
        for match in matches
    )


def surface_findings(
    policy: SurfacePolicy, tree: CommittedTree, repository: str
) -> tuple[SurfaceFinding, ...]:
    """Return every tracked line of the audited revision that a rule refuses.

    Parameters
    ----------
    policy : SurfacePolicy
        The rules and exceptions to apply.
    tree : CommittedTree
        The audited repository at its revision.
    repository : str
        Its name, which selects the exceptions scoped to it.

    Returns
    -------
    tuple[SurfaceFinding, ...]
        The findings, by rule in the policy's order, then in Git's order; a line
        only a pending exception excepts is marked ``pending``.

    Raises
    ------
    RepositoryError
        When Git fails for a reason other than finding no match.
    """
    findings: list[SurfaceFinding] = []
    contents: dict[str, list[bytes]] = {}
    for rule in policy.rules:
        for path, number, _text in tree.matching_lines(rule.pattern, ignore_case=rule.ignore_case):
            if path not in contents:
                contents[path] = (tree.blob_at(tree.revision, path) or b"").split(b"\n")
            lines = contents[path]
            text = _bytewise(lines[number - 1] if number <= len(lines) else b"")
            scoped = [
                item
                for item in policy.exceptions
                if item.rule_id == rule.rule_id and item.applies(repository, path)
            ]
            admitted = [item for item in scoped if item.state == "admitted"]
            if _excepted(rule, text, admitted):
                continue
            pending = _excepted(rule, text, scoped)
            findings.append(SurfaceFinding(rule.rule_id, path, number, pending))
    return tuple(findings)


__all__ = [
    "BADGE_RULE",
    "PUBLIC_SURFACE_POLICY_RESOURCE",
    "PUBLIC_SURFACE_POLICY_SCHEMA",
    "PUBLIC_SURFACE_POLICY_SHA256",
    "SurfaceException",
    "SurfaceFinding",
    "SurfacePolicy",
    "SurfacePolicyError",
    "SurfaceRule",
    "named_path",
    "packaged_surface_policy",
    "parse_surface_policy",
    "surface_findings",
]
