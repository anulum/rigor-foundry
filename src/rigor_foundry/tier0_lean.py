# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what the hosted jobs of a repository prove in Lean
"""Say whether a hosted job builds the Lean proofs of a repository and refuses an open one.

``lake build`` ends with success when a proof is ``sorry``: Lean only warns about it. An
``axiom`` that somebody wrote by hand gives not even a warning. So two things have to hold
in what the hosted jobs run:

- a warning ends the build, and
- the axioms that the proofs rest on are compared with the three that Lean itself has.

Either alone leaves one of the two ways open. The text of the sources adds a third: neither
way may be in use at the commit, because a build passes over a file that nothing imports.
What each option of Lean and Lake does was tried with Lean 4.37.1. ``lean --error=warning`` is
no such option: it names a kind of message that does not exist, and an open proof passes.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Final, Literal

from .tier0_core_evidence import lean_mutation_tests
from .tier0_hosted_commands import hosted_jobs
from .tier0_view import Tier0View, evidence_text

ProofStatus = Literal["y", "check", "gap"]

LEAN_PROJECT = r"(^|/)(lean-toolchain|lakefile\.(lean|toml))$"
"""A tracked path that makes a folder a Lean project."""

_LAKEFILE: Final = re.compile(r"(^|/)lakefile\.(lean|toml)$")

_LAKE: Final = re.compile(
    r"\blake[ \t]+(?:-[^\n;&|]*[ \t])?(?:build|test)\b[^\n;&|]*|\bleanprover/lean-action@[^\n]*"
)
"""A build with Lake up to the end of its command, or the action of the Lean project."""

_LEAN: Final = re.compile(r"\blean[ \t]+(?:[^\n;&|]*[ \t])?([^\s;&|]+\.lean)\b")
"""The compiler on one file."""

_WARNINGS_END_LAKE: Final = re.compile(
    r"--wfail\b|--iofail\b|--fail-level[= ](?:warn(?:ing)?|info|trace)\b"
)
_WARNINGS_END_LEAN: Final = re.compile(r"-D[ \t]*warningAsError=true\b")
_WARNINGS_ARE_ERRORS: Final = re.compile(r"\bwarningAsError\b[^\w]{0,20}true\b")
"""The setting in a lakefile."""

_WARNINGS_SILENCED: Final = re.compile(
    r"\bset_option\s+(?:warn\.sorry|warningAsError)\s+false\b|\bwarn\.sorry\b[^\w]{0,20}false\b"
)

_OPEN_ENDS: Final = re.compile(
    r"(?<![\w.])(?:sorry|admit)(?![\w.'])"
    r"|^[ \t]*(?:@\[[^\]\n]*\][ \t]*|(?:private|protected|noncomputable|unsafe)[ \t]+)*axiom\b",
    re.MULTILINE,
)
"""An open proof, or an axiom that the repository adds."""

_AXIOM: Final = r"(?:propext|Quot\.sound|Classical\.choice)"
"""The axioms of Lean itself."""

_GUARD: Final = re.compile(
    r"/--\s*info:((?:(?!-/).)*)-/\s*#guard_msgs(?:\s*\(([^)]*)\))?\s+in\s+#print\s+axioms\b",
    re.DOTALL,
)
"""The expected message, the options of the comparison, and what is printed."""

_LISTED: Final = re.compile(
    rf"\s*'[^\n]+'\s+(?:depends\s+on\s+axioms:\s*\[{_AXIOM}(?:,\s*{_AXIOM})*\]"
    r"|does\s+not\s+depend\s+on\s+any\s+axioms)\s*"
)
_ANY_GUARD: Final = re.compile(r"#guard_msgs(?:\s*\([^)]*\))?\s+in\s+#print\s+axioms\b")
_AXIOMS_COLLECTED: Final = re.compile(r"\bcollectAxioms\b")

_AXIOMS_PRINTED: Final = re.compile(r"^[ \t]*#print[ \t]+axioms\b", re.MULTILINE)
_AXIOMS_COMPARED: Final = re.compile(rf"\b{_AXIOM}|\bnot depend on any axioms\b")
"""What a script or a step names that reads the printed axioms."""

_EXAMPLES: Final = re.compile(r"^[ \t]*(?:#guard(?:_msgs)?|example)\b", re.MULTILINE)
"""A statement without a name, or one with its expected value; the build evaluates it."""

_DOCUMENTED: Final = re.compile(r"\blinter\.missingDocs\b[^\w]{0,20}true\b")
"""The linter of Lean that warns about a definition without documentation."""

_MARKS: Final = (
    r"^[ \t]*(?:@\[[^\]]*\]\s*|(?:private|protected|public|local|scoped|noncomputable|partial|unsafe"
    r"|nonrec|meta)\s+)*"
)
"""What may stand in front of a declaration on its line."""

_STATES: Final = re.compile(rf"{_MARKS}(?:theorem|lemma|example)\b", re.MULTILINE)
_DEFINES: Final = re.compile(
    rf"{_MARKS}(?:def|abbrev|structure|inductive|coinductive|class|instance|opaque|notation|infix[lr]?"
    r"|prefix|postfix|macro(?:_rules)?|elab(?![^\n]*:[ \t]*command\b))\b",
    re.MULTILINE,
)
"""A declaration that gives a name or a sign its meaning. A new command gives none to a theorem."""

_IMPORTS: Final = re.compile(
    r"^[ \t]*(?:(?:public|private|meta)[ \t]+)*import[ \t]+(?:all[ \t]+)?([^\s]+)", re.MULTILINE
)

_NO_CODE: Final = re.compile(r"/-|--[^\n]*|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^\\'\n])'", re.DOTALL)
"""What starts a comment, a comment up to the end of its line, a text, and a character."""

_COMMENT_ENDS: Final = re.compile(r"/-|-/")


def _comment_end(text: str, start: int) -> int:
    """Return where the comment that starts there ends; it may hold others, as Lean allows."""
    depth = 0
    for sign in _COMMENT_ENDS.finditer(text, start):
        depth += 1 if sign[0] == "/-" else -1
        if depth == 0:
            return sign.end()
    return len(text)


def lean_code(text: str, *, documentation: bool = False, strings: bool = False) -> str:
    """Return a Lean source without its comments and with empty strings.

    Parameters
    ----------
    text : str
        The source.
    documentation : bool, default=False
        Whether ``/-- … -/`` stays, which also holds the message that ``#guard_msgs`` expects.
    strings : bool, default=False
        Whether strings stay as they are.

    Returns
    -------
    str
        The code.
    """
    kept: list[str] = []
    start = 0
    while found := _NO_CODE.search(text, start):
        kept.append(text[start : found.start()])
        start = found.end()
        if found[0] == "/-":
            start = _comment_end(text, found.start())
            comment = text[found.start() : start]
            kept.append(comment if documentation and comment.startswith("/--") else " ")
        elif not found[0].startswith("--"):
            kept.append(found[0] if strings else '""')
    return "".join([*kept, text[start:]])


@dataclass(frozen=True)
class LeanProofs:
    """What a repository's Lean sources hold and what its hosted jobs do with them.

    Attributes
    ----------
    built : bool, default=False
        Whether a hosted job builds a tracked Lean project.
    warnings_end_it : bool, default=False
        Whether a warning ends that build.
    axioms_compared : bool, default=False
        Whether the axioms of the proofs are compared with the axioms of Lean.
    open_ends : bool, default=False
        Whether a source holds an open proof or an axiom of its own.
    examples : bool, default=False
        Whether a source holds statements that only the build evaluates.
    documented : bool, default=False
        Whether the linter for missing documentation is switched on.
    definitions : bool, default=False
        Whether a source that states a theorem, or a source that it imports, defines something,
        or no source states one.
    definitions_tested : bool, default=False
        Whether a hosted job changes the definitions to see whether a proof fails.
    """

    built: bool = False
    warnings_end_it: bool = False
    axioms_compared: bool = False
    open_ends: bool = False
    examples: bool = False
    documented: bool = False
    definitions: bool = False
    definitions_tested: bool = False

    @property
    def status(self) -> ProofStatus:
        """Return ``y`` when both ways past the build are closed, ``check`` when one is open."""
        if not self.built:
            return "gap"
        closed = self.warnings_end_it and self.axioms_compared and not self.open_ends
        return "y" if closed else "check"


def lean_proofs(view: Tier0View) -> LeanProofs:
    """Read the Lean sources of a repository and what its hosted jobs run.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    LeanProofs
        The facts; all of them ``False`` without a tracked Lean project that a job builds.
    """
    files, show = view.committed.files, view.committed.show
    jobs = hosted_jobs(view) if view.file(LEAN_PROJECT) else ()
    building = [job for job in jobs if _LAKE.search(job) or _LEAN.search(job)]
    if not building:
        return LeanProofs()
    settings = "\n".join(
        lean_code(show(path)) if path.endswith(".lean") else evidence_text(path, show(path))
        for path in files
        if _LAKEFILE.search(path)
    )
    sources = {
        path: show(path) for path in files if path.endswith(".lean") and not _LAKEFILE.search(path)
    }
    every = "\n".join(lean_code(text) for text in sources.values())
    silenced = _WARNINGS_SILENCED.search(f"{settings}\n{every}") is not None
    by_setting = _WARNINGS_ARE_ERRORS.search(settings) is not None
    return LeanProofs(
        built=True,
        warnings_end_it=not silenced
        and any(_warnings_end(job, sources, by_setting) for job in building),
        axioms_compared=_axioms_compared(tuple(sources.values()), building),
        open_ends=_OPEN_ENDS.search(every) is not None,
        examples=_EXAMPLES.search(every) is not None,
        documented=_DOCUMENTED.search(f"{settings}\n{every}") is not None,
        definitions=_defines({path: lean_code(text) for path, text in sources.items()}),
        definitions_tested=lean_mutation_tests(view),
    )


def _defines(sources: Mapping[str, str]) -> bool:
    """Return whether a theorem can speak about something that the repository defines.

    Sources without a theorem are programs, and nobody can say what holds their definitions.
    """
    waiting = [path for path, code in sources.items() if _STATES.search(code)]
    if not waiting:
        return True
    seen: set[str] = set()
    while waiting:
        path = waiting.pop()
        if path in seen:
            continue
        if _DEFINES.search(sources[path]):
            return True
        seen.add(path)
        imported = {f"/{name.replace('.', '/')}.lean" for name in _IMPORTS.findall(sources[path])}
        waiting += [other for other in sources if any(f"/{other}".endswith(n) for n in imported)]
    return False


def _axioms_compared(sources: Collection[str], jobs: Iterable[str]) -> bool:
    """Return whether the axioms are compared with those of Lean, in a source or in a job.

    A source does it with ``#guard_msgs`` or with a program that collects them. A job does it
    when it reads what ``#print axioms`` printed. A guard that expects another axiom, or
    drops the message, compares nothing, and one such guard is enough to ask somebody.
    """
    texts = [lean_code(text, documentation=True) for text in sources]
    code = [lean_code(text) for text in sources]
    guards = sum(len(_ANY_GUARD.findall(text)) for text in texts)
    if guards:
        return guards == sum(_holds(guard) for text in texts for guard in _GUARD.finditer(text))
    programs = [
        text for text, own in zip(sources, code, strict=True) if _AXIOMS_COLLECTED.search(own)
    ]
    if any(_AXIOMS_COMPARED.search(lean_code(text, strings=True)) for text in programs):
        return True
    printed = any(_AXIOMS_PRINTED.search(text) for text in code)
    return printed and any(_AXIOMS_COMPARED.search(job) for job in jobs)


def _holds(guard: re.Match[str]) -> bool:
    """Return whether a guard expects only axioms of Lean and compares the whole message."""
    options = guard[2] or "all"
    kinds = re.findall(r"\b(?:info|warning|error|all)\b", options)
    reads = not kinds or "info" in kinds or "all" in kinds
    weaker = re.search(r"\b(?:drop|pass|substring)\b", options)
    return reads and weaker is None and _LISTED.fullmatch(guard[1]) is not None


def _warnings_end(job: str, sources: Collection[str], by_setting: bool) -> bool:
    """Return whether a warning ends the build with Lake, or the compiler on every source."""
    lake = [call[0] for call in _LAKE.finditer(job)]
    if lake and (by_setting or any(_WARNINGS_END_LAKE.search(call) for call in lake)):
        return True
    compiled = {call[1] for call in _LEAN.finditer(job) if _WARNINGS_END_LEAN.search(call[0])}
    return bool(sources) and all(
        any(path == name or path.endswith(f"/{name.removeprefix('./')}") for name in compiled)
        for path in sources
    )
