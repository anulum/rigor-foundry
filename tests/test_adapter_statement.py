# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the adapter statement
"""Hold the statement format to the example that other tools test against too."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from rigor_foundry.adapter_statement import parse_adapter_statement, statement_bytes
from rigor_foundry.standards_assessment import parse_adapter_locks, render_adapter_locks

EXAMPLE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures/adapter-statement-1/example.json").read_text("utf-8")
)

REASONS = {
    "an unknown member": "adapter-statement fields do not match",
    "another schema": "schema_version is not rigor.standards.adapter-statement.v1",
    "a version that names no release": "adapter.version must be a semantic version or a Python",
    "domains that are not sorted": "domains must be a sorted list",
    "a domain that does not exist": "adapter.domains contains unsupported values: zeal",
    "a domain that is no text": "domains must be a sorted list",
    "a tool of another kind": "only a tool of the kind python-distribution",
    "a tool without files": "executable.files must not be empty",
    "files that are no list": "executable.files must be a list",
    "files that are not sorted": "executable.files must be sorted and name nothing twice",
    "a file that is named twice": "executable.files must be sorted and name nothing twice",
    "a digest in capital letters": "executable.files.sha256 is not a SHA-256",
    "a rule file with a path": "config.files fields do not match",
    "a command without words": "command.argv must be a list of texts",
    "a command with a number": "command.argv must be a list of texts",
    "a member that the environment lacks": "environment fields do not match",
    "an environment of another kind": "only a tool of the kind python-distribution",
    "a program that is named twice": "environment.programs must be sorted and name nothing twice",
    "a short commit": "made_by needs a 40-digit commit",
    "a time without its zone": "made_by needs a 40-digit commit and a UTC instant",
}


def _plain_digest(value: object) -> str:
    """Return the digest with the standard library alone, as the document describes it."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def test_the_example_gives_its_digests() -> None:
    """The digests follow from the members, with another program than ours too."""
    statement = parse_adapter_statement(json.dumps(EXAMPLE["statement"]).encode())
    lock = statement.lock()
    assert lock.to_dict() == EXAMPLE["lock"]
    assert EXAMPLE["digests"] == {
        "executable": lock.executable_digest,
        "config": lock.config_digest,
        "command": lock.command_digest,
        "environment": lock.environment_digest,
    }
    for name, digest in EXAMPLE["digests"].items():
        assert _plain_digest(EXAMPLE["statement"][name]) == digest
    command = EXAMPLE["canonical_command"].encode()
    assert hashlib.sha256(command).hexdigest() == EXAMPLE["digests"]["command"]


def test_a_statement_is_read_back_from_its_bytes() -> None:
    """The canonical bytes hold the whole statement."""
    statement = parse_adapter_statement(json.dumps(EXAMPLE["statement"]).encode())
    assert parse_adapter_statement(statement_bytes(statement)) == statement
    assert statement_bytes(statement).endswith(b"}\n")
    assert json.loads(statement_bytes(statement)) == EXAMPLE["statement"]


def test_a_development_version_of_a_distribution_is_locked() -> None:
    """Python counts development versions in a form that semantic versioning does not know."""
    document = {**EXAMPLE["statement"], "version": "0.2.0.dev1"}
    lock = parse_adapter_statement(json.dumps(document).encode()).lock()
    assert lock.version == "0.2.0.dev1"
    assert parse_adapter_locks(render_adapter_locks((lock,)).encode()).locks == (lock,)


def test_a_commit_has_exactly_forty_digits() -> None:
    """A longer text that begins like a commit names none."""
    made_by = {**EXAMPLE["statement"]["made_by"], "revision": "a" * 41}
    document = {**EXAMPLE["statement"], "made_by": made_by}
    with pytest.raises(ValueError, match="made_by needs a 40-digit commit"):
        parse_adapter_statement(json.dumps(document).encode())


def _with_packs(*digests: str) -> bytes:
    """Return the example as the statement of a run with these rule packs."""
    files = [{"role": "pack", "sha256": digest} for digest in digests]
    return json.dumps({**EXAMPLE["statement"], "config": {"files": files}}).encode()


def test_rule_files_of_one_role_follow_each_other_by_digest() -> None:
    """Two packs have one order, so two tools write the same statement."""
    assert parse_adapter_statement(_with_packs("a" * 64, "b" * 64)).lock().config_digest
    for digests in (("b" * 64, "a" * 64), ("a" * 64, "a" * 64)):
        with pytest.raises(ValueError, match=r"config\.files must be sorted and name nothing"):
            parse_adapter_statement(_with_packs(*digests))


def test_a_digest_has_exactly_64_digits() -> None:
    """A longer text that begins like a digest names no file."""
    with pytest.raises(ValueError, match=r"config\.files\.sha256 is not a SHA-256"):
        parse_adapter_statement(_with_packs("a" * 65))


def test_every_refused_case_has_its_reason() -> None:
    """A case that is added to the example needs the reason it is refused for."""
    assert [case["why"] for case in EXAMPLE["refused"]] == list(REASONS)


@pytest.mark.parametrize("case", EXAMPLE["refused"], ids=lambda case: case["why"])
def test_the_refused_cases_are_refused(case: dict[str, Any]) -> None:
    """A statement that two tools could read differently is not read."""
    document = json.loads(json.dumps(EXAMPLE["statement"]))
    *parents, name = case["path"]
    member = document
    for parent in parents:
        member = member[parent]
    if case["value"] is None:
        del member[name]
    else:
        member[name] = case["value"]
    with pytest.raises(ValueError, match=REASONS[case["why"]]):
        parse_adapter_statement(json.dumps(document).encode())


def test_locks_are_written_in_one_order() -> None:
    """The same tools give the same bytes, and the reader takes them."""
    first = parse_adapter_statement(json.dumps(EXAMPLE["statement"]).encode())
    other = parse_adapter_statement(
        json.dumps({**EXAMPLE["statement"], "adapter_id": "another"}).encode()
    )
    text = render_adapter_locks((first.lock(), other.lock()))
    assert text == render_adapter_locks((other.lock(), first.lock()))
    assert parse_adapter_locks(text.encode()).locks == (other.lock(), first.lock())
