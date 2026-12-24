# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — sealing a project profile written by hand
"""Compute the digests of a project profile that a person wrote without them.

Every record of a profile holds the digest of its other fields. A draft leaves the
digests out. A digest that the draft does hold is kept, and has to be right.
"""

from __future__ import annotations

from typing import Final

from .audit_primitives import canonical_digest, require_mapping
from .project_profile import ProjectProfile

_LISTED: Final = (
    ("packs", "selection_digest"),
    ("applicability", "decision_digest"),
    ("overlays", "overlay_digest"),
    ("waivers", "waiver_digest"),
)


def seal_project_profile(draft: object) -> ProjectProfile:
    """Return the project profile of a draft, with every digest computed.

    Parameters
    ----------
    draft : object
        The parsed project profile, complete except for its digests.

    Returns
    -------
    ProjectProfile
        The profile, read back with every check of a sealed one.

    Notes
    -----
    A missing or unknown field, a refused value and a digest of the draft that does not
    match end with ``ValueError``.
    """
    profile = dict(require_mapping(draft, "project profile draft"))
    profile["intent"] = _sealed(profile.get("intent"), "intent", "intent_digest")
    for name, digest in _LISTED:
        profile[name] = [_sealed(item, f"{name}[]", digest) for item in _array(profile, name)]
    variables = [_variable(item) for item in _array(profile, "variables")]
    definitions = {item.get("variable_id"): item["definition_digest"] for item in variables}
    profile["variables"] = variables
    profile["assignments"] = [
        _assignment(item, definitions) for item in _array(profile, "assignments")
    ]
    return ProjectProfile.from_dict(_sealed(profile, "project profile", "profile_digest"))


def _array(profile: dict[str, object], name: str) -> list[object]:
    """Return one array of the draft."""
    value = profile.get(name)
    if not isinstance(value, list):
        raise ValueError(f"project profile draft: {name} must be an array")
    return value


def _sealed(value: object, label: str, digest: str) -> dict[str, object]:
    """Return a record with the digest of its other fields, unless it holds one."""
    record = require_mapping(value, label)
    return record if digest in record else {**record, digest: canonical_digest(record)}


def _with_secret(record: dict[str, object], field: str) -> dict[str, object]:
    """Return a record whose secret reference, when it has one, is sealed."""
    if record.get(field) is None:
        return record
    return {**record, field: _sealed(record[field], field, "reference_digest")}


def _variable(value: object) -> dict[str, object]:
    """Return one sealed variable definition."""
    record = _with_secret(require_mapping(value, "variables[]"), "default_secret_ref")
    return _sealed(record, "variables[]", "definition_digest")


def _assignment(value: object, definitions: dict[object, object]) -> dict[str, object]:
    """Return one sealed assignment, bound to the definition of its variable."""
    record = _with_secret(require_mapping(value, "assignments[]"), "secret_ref")
    bound = {"definition_digest": definitions.get(record.get("variable_id")), **record}
    return _sealed(bound, "assignments[]", "assignment_digest")
