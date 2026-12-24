# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the records and changes that the fuzz targets start from
"""Show without Atheris that the changed records get past the first checks of each parser."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from record_mutation import VALUES, mutate_record
from seed_records import candidate_record, policy_record, report_record, review_record

from rigor_foundry import AuditPolicy, AuditReport, Candidate, ReviewRecord


def _policy(document: object) -> AuditPolicy:
    return AuditPolicy.from_json(json.dumps(document))


TARGETS = pytest.mark.parametrize(
    ("record", "parser", "refusals"),
    [
        (policy_record, _policy, 50),
        (candidate_record, Candidate.from_dict, 25),
        (report_record, AuditReport.from_dict, 75),
        (review_record, ReviewRecord.from_dict, 12),
    ],
)


def _half_characters(value: Any) -> Iterator[Any]:
    """Yield copies of a document, each with half of a character in one text or field name."""
    entries = list(value.items() if isinstance(value, dict) else enumerate(value))
    for position, (key, child) in enumerate(entries):
        others = entries[:position] + entries[position + 1 :]
        changed = [(key, f"{child}\ud800")]
        if isinstance(child, dict | list):
            changed = [(key, item) for item in _half_characters(child)]
        if isinstance(value, dict):
            yield from (dict([*others, entry]) for entry in [*changed, (f"{key}\ud800", child)])
        else:
            yield from ([*value[:position], item, *value[position + 1 :]] for _, item in changed)


def _cut(data: bytes, max_size: int) -> bytes:
    """Return the start of the input, the smallest of all changes to bytes."""
    return data[: max_size // 2]


@TARGETS
def test_a_parser_accepts_its_record(
    record: Callable[[], dict[str, object]], parser: Callable[[object], Any], refusals: int
) -> None:
    """Every change starts from a record that gets through the whole parser."""
    assert refusals
    assert parser(json.loads(json.dumps(record()))).to_dict() == record()


@TARGETS
def test_half_of_a_character_is_refused_wherever_it_stands(
    record: Callable[[], dict[str, object]], parser: Callable[[object], Any], refusals: int
) -> None:
    """The refusal is ours: an error of the codec would show that a check was missing."""
    changed = list(_half_characters(record()))
    assert len(changed) > refusals // 2
    for document in changed:
        with pytest.raises(ValueError) as caught:
            parser(document)
        assert not isinstance(caught.value, UnicodeError)


@TARGETS
def test_changes_reach_the_checks_of_a_parser(
    record: Callable[[], dict[str, object]], parser: Callable[[object], Any], refusals: int
) -> None:
    """The parser refuses the changed records for many reasons and accepts a few of them."""
    valid = json.dumps(record()).encode()
    outcomes: Counter[str] = Counter()
    data = valid
    for seed in range(1000):
        data = mutate_record(data if seed % 5 else valid, 65_536, seed, record(), _cut)
        try:
            parser(json.loads(data))
        except (ValueError, RecursionError) as error:
            outcomes[str(error)] += 1
        else:
            outcomes["accepted"] += 1
    assert outcomes["accepted"]
    assert len(outcomes) > refusals


def test_the_same_seed_gives_the_same_change() -> None:
    """A crash can be found again from the arguments of the run."""
    record = review_record()
    data = json.dumps(record).encode()
    first, second = (
        [mutate_record(data, 65_536, seed, record, _cut) for seed in range(50)] for _ in range(2)
    )
    assert first == second
    assert len(set(first)) > 25


def test_a_change_does_not_write_into_the_shared_values() -> None:
    """A second change of the same call may go into a value that the first one put there."""
    before = json.dumps(VALUES)
    for seed in range(4000):
        mutate_record(b'{"a": 1}', 65_536, seed, {"a": 1}, _cut)
    assert json.dumps(VALUES) == before


@pytest.mark.parametrize("data", [b"", b"\xff", b"[1]", b"{}", b"[" * 200_000])
def test_an_input_without_a_record_becomes_one(data: bytes) -> None:
    """The fuzzer begins with an empty input and goes on from the accepted record."""
    record = {"name": "value", "number": 1}
    changed = {mutate_record(data, 65_536, seed, record, _cut) for seed in range(40)}
    kept = [json.loads(item) for item in changed - {_cut(data, 65_536)}]
    assert len(kept) > 10
    assert all(isinstance(item, dict) for item in kept)


def test_a_result_keeps_to_the_size_and_the_depth_that_can_be_written() -> None:
    """A record that is too large or too deep to write gets a change to its bytes."""
    record = {"name": "value" * 20}
    data = json.dumps(record).encode()
    assert all(len(mutate_record(data, 60, seed, record, _cut)) <= 60 for seed in range(200))
    deep = b'{"a":' * 700 + b"1" + b"}" * 700
    changed = [mutate_record(deep, 65_536, seed, {"a": 1, "b": 2}, _cut) for seed in range(400)]
    assert changed.count(_cut(deep, 65_536)) > 400 // 8
    assert mutate_record(b'{"a": 1}', 65_536, 0, {"a": 1}, _cut)


def test_a_record_may_lose_all_its_fields() -> None:
    """The empty object is an input as well, and nothing is left to change in it."""
    changed = {mutate_record(b"{}", 65_536, seed, {"a": 1}, _cut) for seed in range(100)}
    assert b"{}" in changed
