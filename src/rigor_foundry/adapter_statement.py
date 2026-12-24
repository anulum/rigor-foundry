# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the statement of a gate tool
"""Hold what a gate tool says of itself: its files, rules, command and environment.

A statement holds the four things and not their digests, so a difference can be named.
It proves nothing alone: :mod:`rigor_foundry.adapter_locking` measures the same things
again before a lock is written.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, cast

from .audit_primitives import (
    canonical_digest,
    require_exact_fields,
    require_mapping,
    require_string,
)
from .effective_profile import AdapterLock
from .jcs import canonical_json_bytes, load_json_document
from .python_environment import DISTRIBUTION_KIND

STATEMENT_SCHEMA_VERSION: Final = "rigor.standards.adapter-statement.v1"
MEMBERS: Final = ("executable", "config", "command", "environment")
_FIELDS: Final = frozenset(
    {"schema_version", "adapter_id", "version", "domains", "made_by", *MEMBERS}
)
_MADE_BY: Final = frozenset({"tool", "version", "revision", "made_at"})
_REVISION: Final = re.compile(r"[0-9a-f]{40}")
_INSTANT: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class AdapterStatement:
    """One tool's statement about one gate run.

    Attributes
    ----------
    adapter_id : str
        The name by which controls ask for the tool.
    version : str
        The tool's version.
    domains : tuple[str, ...]
        The audit domains the tool covers, sorted.
    members : dict[str, dict[str, object]]
        The executable, config, command and environment.
    made_by : dict[str, str]
        The tool, version, commit and instant of the statement; in no digest.
    """

    adapter_id: str
    version: str
    domains: tuple[str, ...]
    members: dict[str, dict[str, object]]
    made_by: dict[str, str]

    def lock(self) -> AdapterLock:
        """Return the lock whose digests are those of the four members."""
        digests = {name: canonical_digest(self.members[name]) for name in MEMBERS}
        return AdapterLock.build(
            adapter_id=self.adapter_id,
            version=self.version,
            executable_digest=digests["executable"],
            config_digest=digests["config"],
            command_digest=digests["command"],
            environment_digest=digests["environment"],
            domains=self.domains,
        )

    def to_dict(self) -> dict[str, object]:
        """Return the statement as a JSON document."""
        return {
            "schema_version": STATEMENT_SCHEMA_VERSION,
            "adapter_id": self.adapter_id,
            "version": self.version,
            "domains": list(self.domains),
            **self.members,
            "made_by": dict(self.made_by),
        }


def parse_adapter_statement(data: bytes) -> AdapterStatement:
    """Return the statement of one document.

    Parameters
    ----------
    data : bytes
        The document exactly as read.

    Returns
    -------
    AdapterStatement
        The statement; every list in it is sorted and names nothing twice.

    Raises
    ------
    ValueError
        When a field is missing or unknown, a list is not sorted, a value is no text or
        a digest is none.
    """
    document = require_mapping(load_json_document(data, label="adapter statement"), "statement")
    require_exact_fields(document, _FIELDS, "adapter-statement")
    if document["schema_version"] != STATEMENT_SCHEMA_VERSION:
        raise ValueError(f"the statement's schema_version is not {STATEMENT_SCHEMA_VERSION}")
    made_by = require_mapping(document["made_by"], "made_by")
    require_exact_fields(made_by, _MADE_BY, "made_by")
    made = {name: require_string(made_by[name], f"made_by.{name}") for name in sorted(_MADE_BY)}
    if not _REVISION.fullmatch(made["revision"]) or not _INSTANT.fullmatch(made["made_at"]):
        raise ValueError("made_by needs a 40-digit commit and a UTC instant with seconds")
    executable = _distribution(document["executable"])
    config = _member(document["config"], "config", {"files"})
    _rows(config["files"], "config.files", ("role", "sha256"), key=("role", "sha256"))
    command = _member(document["command"], "command", {"argv"})
    if not command["argv"] or not _texts(command["argv"]):
        raise ValueError("command.argv must be a list of texts")
    environment = _environment(document["environment"])
    domains = document["domains"]
    if not _texts(domains) or domains != sorted(set(cast(list[str], domains))):
        raise ValueError("domains must be a sorted list of texts")
    statement = AdapterStatement(
        adapter_id=require_string(document["adapter_id"], "adapter_id"),
        version=require_string(document["version"], "version"),
        domains=tuple(cast(list[str], domains)),
        members={
            "executable": executable,
            "config": config,
            "command": command,
            "environment": environment,
        },
        made_by=made,
    )
    statement.lock()
    return statement


def _member(value: object, name: str, fields: set[str]) -> dict[str, object]:
    """Return one member that has exactly these fields."""
    member = require_mapping(value, name)
    require_exact_fields(member, frozenset(fields), name)
    return member


def _distribution(value: object) -> dict[str, object]:
    """Return the ``executable`` member."""
    member = _member(value, "executable", {"kind", "name", "version", "files"})
    _kind(member)
    require_string(member["name"], "executable.name")
    require_string(member["version"], "executable.version")
    if not _rows(member["files"], "executable.files", ("path", "sha256"), key=("path",)):
        raise ValueError("executable.files must not be empty")
    return member


def _environment(value: object) -> dict[str, object]:
    """Return the ``environment`` member."""
    names = {"implementation", "python", "platform"}
    lists = {"distributions", "programs", "unlisted"}
    member = _member(value, "environment", {"kind", *names, *lists})
    _kind(member)
    for name in sorted(names):
        require_string(member[name], f"environment.{name}")
    distributions = ("name", "version", "sha256")
    _rows(member["distributions"], "environment.distributions", distributions, key=("name",))
    _rows(member["programs"], "environment.programs", ("name", "sha256"), key=("name",))
    _rows(member["unlisted"], "environment.unlisted", ("path", "sha256"), key=("path",))
    return member


def _kind(member: dict[str, object]) -> None:
    """Refuse a tool of a kind that cannot be measured."""
    if member["kind"] != DISTRIBUTION_KIND:
        raise ValueError(f"only a tool of the kind {DISTRIBUTION_KIND} can be measured")


def _texts(value: object) -> bool:
    """Return whether a value is a list of texts."""
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _rows(value: object, name: str, fields: tuple[str, ...], *, key: tuple[str, ...]) -> int:
    """Check a list of records of texts, sorted by its key, and return its length."""
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    keys = []
    for item in value:
        row = require_mapping(item, name)
        require_exact_fields(row, frozenset(fields), name)
        texts = {field: require_string(row[field], f"{name}.{field}") for field in fields}
        if not _DIGEST.fullmatch(texts["sha256"]):
            raise ValueError(f"{name}.sha256 is not a SHA-256")
        keys.append(tuple(texts[field] for field in key))
    if keys != sorted(set(keys)):
        raise ValueError(f"{name} must be sorted and name nothing twice")
    return len(keys)


def statement_bytes(statement: AdapterStatement) -> bytes:
    """Return the statement's canonical bytes, ending with a line feed."""
    return canonical_json_bytes(statement.to_dict()) + b"\n"
