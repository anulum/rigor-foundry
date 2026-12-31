# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release tags of another history
"""Tell the release tags of a repository from those that another history left behind.

A repository that starts again from a new first commit can still hold the tags of the one
before it. They name releases of other source, so they do not make the new one released.
"""

from __future__ import annotations

from .tier0_repository import CommittedTree, RepositoryError


def unrelated_release_tags(tree: CommittedTree) -> tuple[str, ...]:
    """Return the ``v*`` tags whose commits share no commit with the audited history.

    Parameters
    ----------
    tree : CommittedTree
        The repository at the audited revision.

    Returns
    -------
    tuple[str, ...]
        The names, sorted. A tag on a release branch or on a later commit shares the first
        commit and is not among them. The result is empty when the history cannot be read
        completely, as in a shallow clone: then no tag is ruled out.
    """
    tags = tree.release_tags()
    if tree.unborn_head or not tags:
        return ()
    firsts = _git(tree, "rev-list", "--max-parents=0", tree.revision)
    holding = [argument for first in firsts for argument in ("--contains", first)]
    related = _git(tree, "for-each-ref", "--format=%(refname:strip=2)", *holding, "refs/tags/v*")
    left = {name: commit for name, commit in tags.items() if name not in related}
    try:
        return tuple(
            name
            for name, commit in left.items()
            if tree.object_type(commit) == "commit"
            and not any(tree.is_ancestor(first, commit) for first in firsts)
        )
    except RepositoryError:
        return ()


def _git(tree: CommittedTree, *arguments: str) -> tuple[str, ...]:
    """Return the lines that Git answers about the repository."""
    settings = ("-c", f"safe.directory={tree.path}", "-c", "core.commitGraph=false")
    done = tree.runner.run(tree.path, *settings, *arguments)
    return tuple(done.stdout.decode("utf-8", errors="replace").split())
