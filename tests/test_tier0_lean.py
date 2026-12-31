# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the judgement about Lean proofs
"""Commit Lean projects in the forms that real repositories use and ask what their jobs prove."""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_lean import lean_code, lean_proofs

_WORKFLOW = ".github/workflows/proofs.yml"
_PROJECT = {"proofs/lean-toolchain": "leanprover/lean4:v4.37.1\n"}
_GUARDED = "/-- info: 'a' depends on axioms: [propext] -/\n#guard_msgs in #print axioms a\n"
_PRINTED = "import Proofs\n#print axioms Proofs.a\n"
_ACTION = "- uses: leanprover/lean-action@841eaf6e\n"


def _job(*steps: str) -> dict[str, str]:
    """Return a workflow with one job of these steps."""
    listed = "".join(f"      {step}\n" for step in steps)
    return {_WORKFLOW: f"on: push\njobs:\n  lean:\n    steps:\n{listed}"}


@pytest.mark.parametrize(
    ("files", "status"),
    [
        pytest.param({}, "gap", id="no job"),
        pytest.param(_job("- run: lake env lean --version"), "gap", id="nothing is built"),
        pytest.param(_job("# lake build --wfail"), "gap", id="a remark"),
        pytest.param({"README.md": "Run `lake build --wfail`.\n"}, "gap", id="a page"),
        pytest.param(_job("- run: lake build"), "check", id="a warning is no end"),
        pytest.param(_job("- run: lake build --wfail"), "check", id="an axiom of its own passes"),
        pytest.param(
            {**_job("- run: lake build"), "proofs/A.lean": _GUARDED},
            "check",
            id="an open proof is only a warning",
        ),
        pytest.param(
            {**_job("- run: lake build --wfail"), "proofs/A.lean": _GUARDED},
            "y",
            id="Lean compares the messages",
        ),
        pytest.param(
            {
                **_job("- run: lake -d proofs build"),
                "proofs/A.lean": "unless (← collectAxioms name).all [``propext].contains do\n",
                "proofs/lakefile.toml": "leanOptions = { warningAsError = true }\n",
            },
            "y",
            id="an audit in Lean and a setting in TOML",
        ),
        pytest.param(
            {
                **_job(_ACTION + '        with:\n          build-args: "--wfail"'),
                "proofs/A.lean": _GUARDED,
            },
            "y",
            id="the action with an argument",
        ),
        pytest.param(
            {
                **_job("- run: lake build --wfail"),
                "proofs/A.lean": _GUARDED,
                "proofs/lakefile.lean": "leanOptions := #[⟨`warningAsError, false⟩]\n",
            },
            "y",
            id="the call has precedence over a setting",
        ),
        pytest.param(
            {
                **_job("- run: lake build"),
                "proofs/A.lean": _GUARDED,
                "proofs/lakefile.lean": "leanOptions := #[⟨`warningAsError, true⟩]\n",
            },
            "y",
            id="a setting in Lean",
        ),
        pytest.param(
            {
                **_job("- run: lake build --wfail"),
                "proofs/Axioms.lean": _PRINTED,
            },
            "check",
            id="printed and never read",
        ),
        pytest.param(
            {
                **_job("- run: make proofs"),
                "Makefile": (
                    "proofs:\n\tcd proofs && lean -DwarningAsError=true Axioms.lean > out.txt\n"
                    "\tpython -m tools.check_axioms out.txt\n"
                ),
                "tools/check_axioms.py": 'ALLOWED = {"propext", "Quot.sound"}\n',
                "proofs/Axioms.lean": _PRINTED,
            },
            "y",
            id="a target of Make and a module that compares",
        ),
        pytest.param(
            {
                **_job("- run: bash scripts/all.sh"),
                "scripts/all.sh": "sh ./scripts/proofs/lean.sh\n",
                "scripts/proofs/lean.sh": "lake build --wfail\ngrep -v propext axioms.txt\n",
                "proofs/Axioms.lean": _PRINTED,
            },
            "y",
            id="a script that a script calls",
        ),
        pytest.param(
            {
                "scripts/lean.sh": "lake build --wfail\n",
                "proofs/A.lean": _GUARDED,
                **_job("- run: pytest"),
            },
            "gap",
            id="a script that nobody calls",
        ),
        pytest.param(
            {
                **_job("- run: lake build", "- run: grep -rn sorry proofs && exit 1"),
                "proofs/A.lean": "theorem a : True := trivial\n",
            },
            "check",
            id="a search for the word",
        ),
    ],
)
def test_a_proof_counts_when_the_job_refuses_an_open_one(
    tmp_path: Path, files: dict[str, str], status: str
) -> None:
    """Both ways past the build have to be closed in what the hosted jobs run.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    files : dict[str, str]
        The files beside the Lean project.
    status : str
        The answer.
    """
    view = release_view(tmp_path / "repository", {"Makefile": "all:\n", **_PROJECT, **files})
    assert lean_proofs(view).status == status


def test_a_repository_without_a_project_has_no_proofs(tmp_path: Path) -> None:
    """A call of Lake alone shows no project, whatever it would build."""
    files = {**_job("- run: lake build --wfail"), "proofs/A.lean": _GUARDED}
    assert lean_proofs(release_view(tmp_path / "repository", files)).status == "gap"


def _guard(expected: str, options: str = "") -> str:
    """Return a source that expects this message about the axioms of a theorem."""
    return f"/-- info: {expected} -/\n#guard_msgs{options} in #print axioms a\n"


WFAIL = _job("- run: lake build --wfail")
ACCEPTED = _guard("'a' depends on axioms: [propext]")


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {
                **_job("- run: lake build"),
                "proofs/lakefile.toml": "# leanOptions = { warningAsError = true }\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a setting that is a remark in TOML",
        ),
        pytest.param(
            {
                **_job("- run: lake build"),
                "proofs/lakefile.lean": "-- ⟨`warningAsError, true⟩\n/- /- ⟨`warningAsError, true⟩ -/ -/\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a setting that is a remark in Lean",
        ),
        pytest.param(
            {**WFAIL, "proofs/A.lean": f"/-\n{ACCEPTED}\n-/\n-- #guard_msgs in #print axioms a\n"},
            id="a guard inside a remark",
        ),
        pytest.param(
            {**WFAIL, "proofs/A.lean": _guard("'a' depends on axioms: [propext, by_hand]")},
            id="a guard that expects an axiom written by hand",
        ),
        pytest.param(
            {**WFAIL, "proofs/A.lean": ACCEPTED + _guard("'b' depends on axioms: [sorryAx]")},
            id="one guard of two expects an open proof",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": _guard("'a' depends on axioms: [propext]", " (drop info)"),
            },
            id="a guard that drops the message",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": _guard(
                    "'a' depends on axioms: [propext]", " (substring := true, info)"
                ),
            },
            id="a guard that reads a part of the message",
        ),
        pytest.param(
            {**WFAIL, "proofs/A.lean": _guard("'a' depends on axioms: [propext]", " (error)")},
            id="a guard that reads errors alone",
        ),
        pytest.param(
            {**WFAIL, "proofs/A.lean": f"set_option warn.sorry false\n{ACCEPTED}"},
            id="a source that silences the warning",
        ),
        pytest.param(
            {
                **_job("- run: lake build"),
                "proofs/lakefile.toml": "leanOptions = { warningAsError = true, warn.sorry = false }\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a setting that silences the warning",
        ),
        pytest.param(
            {
                **_job("- run: lake build", "- run: ruff check --error=warning --wfail"),
                "proofs/A.lean": ACCEPTED,
            },
            id="the option of another program",
        ),
        pytest.param(
            {**_job("- run: lake build || true", "- run: lake build"), "proofs/A.lean": ACCEPTED},
            id="a build whose failure is thrown away beside one without the option",
        ),
        pytest.param(
            {
                **_job("- run: lean --error=warning proofs/A.lean"),
                "proofs/A.lean": ACCEPTED,
            },
            id="an option of Lean that refuses nothing",
        ),
        pytest.param(
            {
                "scripts/check.sh": "lean -DwarningAsError=true proofs/Axioms.lean\ngrep propext\n",
                **_job("- run: lake build && scripts/check.sh"),
                "proofs/Axioms.lean": _PRINTED,
                "proofs/Main.lean": "theorem b : True := trivial\n",
            },
            id="the compiler reads one source of two with the option",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": ACCEPTED,
                "proofs/B.lean": "theorem b : 1 = 2 := by sorry\n",
            },
            id="an open proof in a file that nothing imports",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": ACCEPTED,
                "proofs/B.lean": "@[simp] private axiom b : 1 = 2\n",
            },
            id="an axiom in a file that nothing imports",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": "for used in ← collectAxioms name do\n  logInfo used\n",
            },
            id="a program that lists the axioms and compares nothing",
        ),
        pytest.param(
            {
                **_job("- run: lake build --wfail", "- run: grep sorryAx axioms.txt && exit 1"),
                "proofs/Axioms.lean": _PRINTED,
            },
            id="a search for the axiom of open proofs alone",
        ),
        pytest.param(
            {
                **_job("- run: make proofs || true", "- run: lake build"),
                "Makefile": "proofs:\n\tlake build --wfail\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a target of Make whose failure is thrown away",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": ACCEPTED
                + _guard("'b' depends on axioms: [by_hand]", " (\n  drop info\n)"),
            },
            id="options over three lines beside a good guard",
        ),
        pytest.param(
            {
                **WFAIL,
                ".github/workflows/other.yml": (
                    "on: push\njobs:\n  words:\n    steps:\n      - run: echo propext\n"
                ),
                "proofs/Axioms.lean": _PRINTED,
            },
            id="another job that names an axiom",
        ),
    ],
)
def test_each_way_past_the_build_asks_somebody(tmp_path: Path, files: dict[str, str]) -> None:
    """A job that lets an open proof or a new axiom pass is never taken for one that refuses it.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    files : dict[str, str]
        The files beside the Lean project.
    """
    view = release_view(tmp_path / "repository", {**_PROJECT, **files})
    assert lean_proofs(view).status == "check"


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {
                **_job("- run: bash check.sh\n        working-directory: proofs"),
                "proofs/check.sh": "lake build --wfail\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a script from the working directory of its step",
        ),
        pytest.param(
            {
                **_job("- run: cd proofs && ./verify"),
                "proofs/verify": "#!/bin/sh\nlake build --fail-level=warning\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a script without an ending",
        ),
        pytest.param(
            {**_job("- run: lake test --wfail"), "proofs/A.lean": ACCEPTED},
            id="the test driver of Lake",
        ),
        pytest.param(
            {
                **_job(
                    "- run: lake build --wfail",
                    "- run: grep -c 'does not depend on any axioms' axioms.txt",
                ),
                "proofs/Axioms.lean": _PRINTED,
            },
            id="proofs that may use no axiom at all",
        ),
        pytest.param(
            {**WFAIL, "proofs/A.lean": _guard("'a' does not depend on any axioms", " (all)")},
            id="a guard that expects no axiom at all",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": _guard(
                    "'a' depends on axioms: [propext,\n Classical.choice,\n Quot.sound]",
                    " (whitespace := lax)",
                ),
            },
            id="a guard over three lines",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": (
                    "/--\ninfo: 'a'' depends on axioms: [propext]\n-/\n"
                    "#guard_msgs in\n#print axioms a'\n"
                ),
            },
            id="the form that Lean writes, for a name with a prime",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": (
                    'def accepted := ["propext", "Quot.sound"] -- [by_hand]\n'
                    "unless (← collectAxioms name).all accepted.contains do\n"
                ),
            },
            id="a program that names the axioms in strings",
        ),
        pytest.param(
            {
                **_job("- run: lake build"),
                "proofs/lakefile.lean": "leanOptions := #[⟨`warningAsError,\n    true⟩]\n",
                "proofs/A.lean": ACCEPTED,
            },
            id="a setting over two lines",
        ),
        pytest.param(
            {
                **_job("- run: python tools/prove.py"),
                "tools/prove.py": 'run(["lake", "build", "--wfail"], check=True)\n',
                "proofs/A.lean": ACCEPTED,
            },
            id="a command that Python gives as a list",
        ),
        pytest.param(
            {
                **WFAIL,
                "proofs/A.lean": f'{ACCEPTED}/-- No sorry here. -/\ndef a := "sorry" -- an axiom\n',
            },
            id="the words in documentation, a text and a remark",
        ),
    ],
)
def test_a_job_that_refuses_both_is_seen_in_each_form(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """A repository keeps the row whatever way it chose to refuse open proofs and new axioms.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    files : dict[str, str]
        The files beside the Lean project.
    """
    view = release_view(tmp_path / "repository", {**_PROJECT, **files})
    assert lean_proofs(view).status == "y"


@pytest.mark.parametrize(
    ("source", "code"),
    [
        ("a -- b\nc", "a \nc"),
        ("a /- b /- c -/ d -/ e", "a   e"),
        ("a /- open", "a  "),
        ('a "-- \\" /-" b', 'a "" b'),
        ("a '\"' b -- c", 'a "" b '),
        ("a /-- b -/ c", "a   c"),
        ("h' x' -/ y", "h' x' -/ y"),
    ],
)
def test_the_code_of_a_source_has_no_remarks(source: str, code: str) -> None:
    """Comments may hold comments, and a text may hold the signs of both."""
    assert lean_code(source) == code


def test_documentation_stays_when_it_is_asked_for() -> None:
    """The message that a guard expects stands in a documentation comment."""
    assert lean_code("/-- a -/ b /- c -/ d", documentation=True) == "/-- a -/ b   d"
    assert lean_code('"--" -- a', strings=True) == '"--" '
