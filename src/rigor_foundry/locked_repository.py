# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — repository facts bound into a profile lock
"""Name the repository facts that decided which controls of a lock apply.

The lock holds the digests of the repository profile and of the standards registry,
not their content. A reader who has both files can repeat every decision.
"""

from __future__ import annotations

from dataclasses import dataclass

from .audit_primitives import require_mapping, require_string
from .model_primitives import require_digest, require_identifier

_FIELDS = frozenset({"repository", "kind", "repository_profile_sha256", "registry_sha256"})


@dataclass(frozen=True)
class LockedRepository:
    """The repository a lock was resolved for, and the files its facts came from.

    Attributes
    ----------
    repository : str
        The repository's name in its profile.
    kind : str
        The repository kind, as the standards audit names it.
    repository_profile_sha256 : str
        SHA-256 of the repository profile's bytes.
    registry_sha256 : str
        SHA-256 of the standards registry's bytes.
    """

    repository: str
    kind: str
    repository_profile_sha256: str
    registry_sha256: str

    def __post_init__(self) -> None:
        """Refuse a malformed name or digest, however the record was made."""
        require_identifier(self.repository, "repository_facts.repository")
        require_identifier(self.kind, "repository_facts.kind")
        require_digest(
            self.repository_profile_sha256, "repository_facts.repository_profile_sha256"
        )
        require_digest(self.registry_sha256, "repository_facts.registry_sha256")

    def to_dict(self) -> dict[str, object]:
        """Return the record as the lock serialises it."""
        return {
            "repository": self.repository,
            "kind": self.kind,
            "repository_profile_sha256": self.repository_profile_sha256,
            "registry_sha256": self.registry_sha256,
        }

    @classmethod
    def from_dict(cls, value: object) -> LockedRepository:
        """Return the record of a serialised lock.

        Parameters
        ----------
        value : object
            The lock's ``repository_facts``.

        Returns
        -------
        LockedRepository
            The validated record.

        Raises
        ------
        ValueError
            When a field is missing, unknown or malformed.
        """
        data = require_mapping(value, "lock.repository_facts")
        if set(data) != _FIELDS:
            raise ValueError("lock.repository_facts has missing or unknown fields")
        return cls(
            **{name: require_string(data[name], f"repository_facts.{name}") for name in _FIELDS}
        )
