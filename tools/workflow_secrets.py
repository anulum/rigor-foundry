# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — workflows without stored secrets
"""Refuse a workflow or action that reads a stored secret.

GitHub makes the token of a job for that job, and it ends with it. Publication uses the
identity of the workflow. Any other secret would have to be stored, guarded and renewed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from tools._repository import ROOT
from tools.ci_workflows import read_workflow

# Two closing braces inside a quoted text do not end the expression.
_EXPRESSION = re.compile(r"\$\{\{((?:'[^']*'|[^'])*?)\}\}")
_STORED = re.compile(r"\bsecrets\b(?!\.GITHUB_TOKEN\b)", re.IGNORECASE)


def _places(value: object, place: str = "") -> Iterator[str]:
    """Yield where a part of a workflow reads or hands on a stored secret."""
    if isinstance(value, list):
        for number, part in enumerate(value, 1):
            yield from _places(part, f"{place}[{number}]")
    elif isinstance(value, dict):
        for key, part in value.items():
            inside = f"{place}.{key}" if place else str(key)
            # A job hands its secrets to a called workflow, which declares them, by this key.
            if key == "secrets":
                yield inside
            # GitHub reads the whole text of a condition as an expression.
            elif key == "if" and isinstance(part, str):
                yield from _places("${{" + part + "}}", inside)
            else:
                yield from _places(part, inside)
    elif isinstance(value, str) and any(map(_STORED.search, _EXPRESSION.findall(value))):
        yield place


def secret_errors(root: Path = ROOT) -> list[str]:
    """Return each place where a workflow or action reads a stored secret.

    Parameters
    ----------
    root : Path
        Repository whose workflows and composite actions are read.

    Returns
    -------
    list[str]
        One finding for each place, and one for each file that cannot be read.
    """
    errors: list[str] = []
    github = root / ".github"
    for path in sorted([*github.glob("workflows/*.y*ml"), *github.glob("actions/**/action.y*ml")]):
        relative = path.relative_to(root).as_posix()
        try:
            document = read_workflow(path)
        except (OSError, ValueError):
            errors.append(f"{relative}: file cannot be read for its secrets")
            continue
        errors.extend(f"{relative}: {place} reads a stored secret" for place in _places(document))
    return errors
