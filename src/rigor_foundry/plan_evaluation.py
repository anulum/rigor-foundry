# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what has to hold before a plan change set is admitted
"""Judge the evaluation of a plan change set before its admission is signed.

An admission says ``ADMIT`` and carries only the digest of the findings. Nobody can see
from it whether one of them was blocking, so the signer has to read them first. The same
holds for the base definitions: a verifier finds them in the statement, and only the
signer had the graph of items from before the change.

One kind of change set is admitted: each patch replaces one whole item that the graph
held before, as the publication of drafted items does. Everything else is refused. The
state of an item is not read, so whether it was a draft is left to the verifier.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Final

from .audit_primitives import require_string
from .model_primitives import require_identifier

_FINDING_FIELDS: Final = frozenset({"blocking", "code", "message", "subject"})
_PATCH_FIELDS: Final = frozenset({"op", "path", "value"})
_ITEM: Final = re.compile(r"[A-Z]{2,8}-[1-9][0-9]*")
_ITEM_PATH: Final = re.compile(rf"/items/({_ITEM.pattern})")


def require_passing_findings(findings: Sequence[object]) -> None:
    """Refuse findings of another form, and findings that hold a blocking one.

    Parameters
    ----------
    findings : Sequence[object]
        The findings of the evaluation. Each is a mapping with exactly ``code``, a
        portable identifier, ``subject``, an item id or ``None``, ``blocking``, a
        boolean, and ``message``, a text.

    Raises
    ------
    ValueError
        If a finding has another form, or if it is blocking.
    """
    for position, finding in enumerate(findings):
        where = f"findings[{position}]"
        if not isinstance(finding, Mapping) or finding.keys() != _FINDING_FIELDS:
            raise ValueError(f"{where} must have exactly {', '.join(sorted(_FINDING_FIELDS))}")
        code = require_identifier(finding["code"], f"{where}.code")
        require_string(finding["message"], f"{where}.message")
        subject = finding["subject"]
        if subject is not None:
            subject = require_string(subject, f"{where}.subject")
            if _ITEM.fullmatch(subject) is None:
                raise ValueError(f"{where}.subject must be an item id or null")
        if type(finding["blocking"]) is not bool:
            raise ValueError(f"{where}.blocking must be true or false")
        if finding["blocking"]:
            raise ValueError(f"{where} is blocking: {code}")


def replaced_items(patches: object) -> frozenset[str]:
    """Return the items that the patches of a change set replace.

    Parameters
    ----------
    patches : object
        The ``patches`` of one ``plan_changeset.v1`` document.

    Returns
    -------
    frozenset[str]
        The id of each replaced item, at least one.

    Raises
    ------
    ValueError
        If there is no patch, if one does something else than to replace one whole item
        under its own id, or if two replace the same item.
    """
    if not isinstance(patches, list) or not patches:
        raise ValueError("changeset.patches must list at least one replacement")
    items: set[str] = set()
    for position, patch in enumerate(patches):
        where = f"changeset.patches[{position}]"
        if not isinstance(patch, Mapping) or patch.keys() != _PATCH_FIELDS:
            raise ValueError(f"{where} must have exactly {', '.join(sorted(_PATCH_FIELDS))}")
        path = _ITEM_PATH.fullmatch(require_string(patch["path"], f"{where}.path"))
        if patch["op"] != "replace" or path is None:
            raise ValueError(f"{where} must replace one whole item")
        value = patch["value"]
        if not isinstance(value, Mapping) or value.get("id") != path[1]:
            raise ValueError(f"{where}.value must be the item {path[1]}")
        if path[1] in items:
            raise ValueError(f"{where} replaces {path[1]} a second time")
        items.add(path[1])
    return frozenset(items)


def require_named_owners(patches: object, namespaces: Sequence[str]) -> None:
    """Refuse a change set that replaces an item of a namespace that it does not name.

    Who has to approve a change follows from the namespaces it names, so an item of
    another one would be changed without its owner.

    Parameters
    ----------
    patches : object
        The ``patches`` of one ``plan_changeset.v1`` document.
    namespaces : Sequence[str]
        The namespaces of the same document. One without a replaced item is accepted.

    Raises
    ------
    ValueError
        If a patch is no replacement, or if it replaces an item of another namespace.
    """
    foreign = sorted(
        item for item in replaced_items(patches) if item.partition("-")[0] not in namespaces
    )
    if foreign:
        raise ValueError(f"changeset.namespaces does not name the owner of: {', '.join(foreign)}")


def require_known_bases(
    patches: object,
    base_definitions: Mapping[str, str],
    prior_definitions: Mapping[str, object],
) -> None:
    """Refuse base definitions that are not those of the replaced items.

    Parameters
    ----------
    patches : object
        The ``patches`` of one ``plan_changeset.v1`` document.
    base_definitions : Mapping[str, str]
        The definition digest of each item, as the change set names it.
    prior_definitions : Mapping[str, object]
        The definition digest of each item in the graph from before the change. It may
        hold items that the change set does not touch.

    Raises
    ------
    ValueError
        If a patch is no replacement, if the base definitions name other items than the
        patches replace, or if one differs from the graph.
    """
    items = replaced_items(patches)
    if base_definitions.keys() != items:
        named = ", ".join(sorted(base_definitions.keys() ^ items))
        raise ValueError(f"changeset.base_definitions and its patches differ in: {named}")
    changed = sorted(
        item for item in items if base_definitions[item] != prior_definitions.get(item)
    )
    if changed:
        raise ValueError(f"the graph has another definition of: {', '.join(changed)}")
