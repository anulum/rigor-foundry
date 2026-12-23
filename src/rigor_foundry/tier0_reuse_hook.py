# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — commands of the official REUSE commit hook
"""Name the command that the official REUSE hook of ``pre-commit`` runs.

The hook ``reuse`` of the project ``fsfe/reuse-tool`` runs ``reuse lint``, but a
configuration that uses it holds only the repository's address and the hook's id. The
words of the command stand in the hook's own manifest: ``entry: reuse`` and
``args: ["lint"]``, the same in each release read for this module, v1.1.2, v2.1.0,
v3.0.2, v4.0.3, v5.0.2 and v6.2.0. ``pre-commit`` lays the configuration's values over
the manifest's, and so does this module.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from .workflow_yaml import WorkflowFormatError, WorkflowValue, parse_workflow_yaml

_OFFICIAL_REPOSITORY = re.compile(
    r"https://(?:github\.com|codeberg\.org)/fsfe/reuse-tool(?:\.git)?/?", re.IGNORECASE
)


def _words(settings: Mapping[str, WorkflowValue], key: str) -> tuple[str, ...]:
    """Return the scalars of the list ``key``, empty where the key is absent."""
    return tuple(item.scalar() for item in settings[key].sequence()) if key in settings else ()


def reuse_hook_commands(pre_commit: str) -> tuple[str, ...]:
    """Return the commands that the official REUSE hooks of a configuration run.

    Parameters
    ----------
    pre_commit : str
        Committed text of ``.pre-commit-config.yaml``.

    Returns
    -------
    tuple[str, ...]
        One command, its words joined by a space, for each hook ``reuse`` of the
        official repository that a Git hook starts. A hook whose only stage is
        ``manual`` is left out, because no Git hook starts it. The tuple is empty
        for a text that is not a readable configuration.
    """
    commands: list[str] = []
    try:
        root = parse_workflow_yaml(pre_commit).mapping()
        for entry in root["repos"].sequence() if "repos" in root else ():
            repository = entry.mapping()
            if "repo" not in repository or "hooks" not in repository:
                continue
            if not _OFFICIAL_REPOSITORY.fullmatch(repository["repo"].scalar()):
                continue
            for item in repository["hooks"].sequence():
                hook = item.mapping()
                if "id" not in hook or hook["id"].scalar() != "reuse":
                    continue
                stages = _words(hook, "stages") or _words(root, "default_stages")
                if set(stages) == {"manual"}:
                    continue
                program = hook["entry"].scalar() if "entry" in hook else "reuse"
                arguments = _words(hook, "args") if "args" in hook else ("lint",)
                commands.append(" ".join((program, *arguments)))
    except WorkflowFormatError:
        return ()
    return tuple(commands)
