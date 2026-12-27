# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — hosted checks of the commit that a release is made from
"""Let a release begin only when the hosted checks of its commit have succeeded.

A tag can name any commit. So the first job of ``release.yml`` reads the check runs of the
tagged commit from GitHub and hands the answer to this tool. It passes when each of
:data:`REQUIRED_CHECKS` is there and its newest run succeeded. A check that is missing, has
not ended, was skipped or ended in any other way stops the release. So does an answer that
is not whole or that speaks about another commit.

The answer is what ``gh api --paginate --slurp`` writes for
``repos/OWNER/REPO/commits/SHA/check-runs``: a list of the pages, each as GitHub documents
it. The tool needs only the standard library and runs before anything is installed.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Final

REQUIRED_CHECKS: Final[Mapping[str, str]] = {
    "CI gate": "ci.yml",
    "security-gate": "security.yml",
    "analyse": "codeql.yml",
    "atheris": "fuzz.yml",
    "build": "docs.yml",
    "hooks": "pre-commit.yml",
    "lean": "formal.yml",
    "smoke": "docker.yml",
}
"""The check that speaks for each workflow which runs on every push to ``main``.

The first two judge every other job of their workflow. ``code-scanning.yml`` and
``scorecard.yml`` are missing, because they hand a report to GitHub and judge no commit.
"""
ACTIONS_APP: Final = "github-actions"
"""The app whose check runs are the jobs of the workflows."""


class AnswerError(ValueError):
    """The answer is not the whole list of the check runs of the commit."""


def read_check_runs(document: object, commit: str) -> list[Mapping[str, object]]:
    """Return every check run of an answer that is whole and about one commit.

    Parameters
    ----------
    document : object
        The decoded list of pages.
    commit : str
        The full id of the commit.

    Returns
    -------
    list[Mapping[str, object]]
        The check runs, each once, as GitHub describes them.

    Raises
    ------
    AnswerError
        When a page or a check run has another form, a check run belongs to another commit,
        or GitHub counts more check runs than the pages hold.
    """
    if not isinstance(document, list):
        raise AnswerError("the answer is not a list of pages")
    runs: dict[int, Mapping[str, object]] = {}
    counted = 0
    for page in document:
        match page:
            case {"total_count": int(total), "check_runs": list(entries)}:
                counted = max(counted, total)
            case _:
                raise AnswerError("a page has no list of check runs or does not count them")
        for entry in entries:
            match entry:
                case {"id": int(identifier), "name": str(), "head_sha": str(head)}:
                    runs[identifier] = entry
                case _:
                    raise AnswerError("a check run has no id, no name or no commit")
            if head != commit:
                raise AnswerError(f"check run {identifier} belongs to the commit {head!r}")
    if len(runs) < counted:
        raise AnswerError(f"GitHub counts {counted} check runs, but {len(runs)} were read")
    return list(runs.values())


def _problem(runs: Sequence[Mapping[str, object]]) -> str | None:
    """Return why the runs of one check stop a release, or ``None`` when they do not."""
    if not runs:
        return "has no run for this commit"
    conclusions: dict[datetime, set[str]] = {}
    for run in runs:
        match run.get("app"):
            case {"slug": str(slug)} if slug == ACTIONS_APP:
                pass
            case _:
                return "has a run that is not a job of GitHub Actions"
        match run:
            case {"status": "completed", "conclusion": str(conclusion), "started_at": str(start)}:
                moment = datetime.strptime(start, "%Y-%m-%dT%H:%M:%S%z")
                conclusions.setdefault(moment, set()).add(conclusion)
            case {"status": "completed"}:
                return "has a completed run without a conclusion or a start"
            case _:
                return f"has a run that has not ended; its status is {run.get('status')!r}"
    others = sorted(conclusions[max(conclusions)] - {"success"})
    return f"ended with {others[0]!r} in its newest run" if others else None


def check_errors(document: object, commit: str) -> list[str]:
    """Return why the hosted checks of a commit stop its release.

    Parameters
    ----------
    document : object
        The decoded list of pages.
    commit : str
        The full id of the commit.

    Returns
    -------
    list[str]
        One message for each required check that did not succeed; empty when all did.

    Raises
    ------
    ValueError
        When :func:`read_check_runs` refuses the answer, or the start of a run is no time.
    """
    runs = read_check_runs(document, commit)
    problems = {
        name: _problem([run for run in runs if run["name"] == name]) for name in REQUIRED_CHECKS
    }
    return [
        f"{name} ({REQUIRED_CHECKS[name]}) {problem}"
        for name, problem in problems.items()
        if problem is not None
    ]


def main(argv: Sequence[str] | None = None) -> int:
    """Judge the check runs of the commit that a tag names.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments, or ``None`` for those of the process.

    Returns
    -------
    int
        0 when every required check succeeded, otherwise 1.
    """
    parser = argparse.ArgumentParser(description="Require the hosted checks of a commit.")
    parser.add_argument("--commit", required=True, help="the full id of the commit")
    parser.add_argument("answer", type=Path, help="the pages of its check runs, as JSON")
    arguments = parser.parse_args(argv)
    try:
        document = json.loads(arguments.answer.read_text(encoding="utf-8"))
        errors = check_errors(document, arguments.commit)
    except (OSError, ValueError) as fault:
        errors = [str(fault)]
    for error in errors:
        print(f"hosted checks refused: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"the hosted checks of {arguments.commit} succeeded: {', '.join(REQUIRED_CHECKS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
