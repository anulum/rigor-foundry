# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — three rules answer as their proved models do
"""Hold three rules of the package to the models that are proved in Lean.

``formal/lean/conformance.json`` is what the models answer over small complete
domains. The workflow ``formal.yml`` computes it again and fails on a difference. Here
the package answers the same questions, so a change on either side fails.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from signing_fixtures import trust_store
from test_assessment_evidence_validation import INSTANT, attestation, contract, subject

from rigor_foundry.assessment_evidence_validation import validate_original_reviewers
from rigor_foundry.condition_evaluation import evaluate_condition_state
from rigor_foundry.condition_facts import ConditionFact
from rigor_foundry.condition_language import ConditionExpression
from rigor_foundry.permit_consumption_ledger_v2 import ConsumedPermitLedgerV2
from tools._repository import ROOT
from tools.check_lean_axioms import claimed_theorems

LEAN = ROOT / "formal" / "lean"
TABLE: dict[str, Any] = json.loads((LEAN / "conformance.json").read_text(encoding="utf-8"))
UUIDS = {
    name: f"00000000-0000-4000-8000-00000000000{place}" for place, name in enumerate("xyz", 1)
}
WHEN = "2026-12-24T12:00:00Z"
Anchor = tuple[int, str]
"""A number of rows and the head after them."""
Consume = Callable[[ConsumedPermitLedgerV2, Anchor, tuple[str, str | None]], str]


def _condition(node: Any) -> ConditionExpression:
    """Build a condition of the table: a leaf by its name, or an operator with its children."""
    if node == "a":
        return ConditionExpression.build("eq", reference="a", value=True)
    if node == "b":
        return ConditionExpression.build("exists", reference="b")
    operator, *children = node
    return ConditionExpression.build(operator, children=tuple(map(_condition, children)))


def test_conditions_answer_as_the_model_does() -> None:
    """Every condition of the table gives the model's answer for all sixteen pairs of facts."""
    facts = {
        "true": ConditionFact.known(True),
        "false": ConditionFact.known(False),
        "absent": ConditionFact.absent(),
        "unknown": ConditionFact.unknown(),
    }
    assert TABLE["facts"] == list(facts)
    for node, answers in TABLE["conditions"]:
        condition = _condition(node)
        found = "".join(
            evaluate_condition_state(condition, {"a": a, "b": b}).value[0]
            for a in facts.values()
            for b in facts.values()
        )
        assert found == answers, node


def test_complete_facts_answer_as_the_boolean_evaluation_does() -> None:
    """Without an unknown fact the older Boolean evaluation gives the same answers."""
    names, values = TABLE["facts"], {"true": True, "false": False}
    for node, answers in TABLE["conditions"]:
        condition = _condition(node)
        for place, letter in enumerate(answers):
            pair = {"a": names[place // len(names)], "b": names[place % len(names)]}
            if "unknown" in pair.values():
                continue
            context = {name: values[fact] for name, fact in pair.items() if fact in values}
            assert condition.evaluate(context) is (letter == "t"), (node, pair)


def _directly(ledger: ConsumedPermitLedgerV2, anchor: Anchor, ids: tuple[str, str | None]) -> str:
    """Consume through the ledger itself and return the new head."""
    return ledger.consume(
        permit_id=ids[0], single_use_id=ids[1], permit_digest="ab" * 32, expires_at=WHEN
    )


def _through_a_lease(
    ledger: ConsumedPermitLedgerV2, anchor: Anchor, ids: tuple[str, str | None]
) -> str:
    """Consume through an admission lease on the current tail and return the new head."""
    with ledger.locked_admission(
        selected_count=anchor[0], selected_head_digest=anchor[1]
    ) as lease:
        return lease.consume(
            permit_id=ids[0], single_use_id=ids[1], permit_digest="ab" * 32, expires_at=WHEN
        ).head_digest


def _step(
    ledger: ConsumedPermitLedgerV2, consume: Consume, anchor: Anchor, operation: str
) -> Anchor | None:
    """Run one operation of the table and return the new anchor, or None when it is refused."""
    if operation == "recover":
        with ledger.path.open("ab") as stream:
            stream.write(b"torn")
        head = ledger.recover_torn_tail(recovered_at=WHEN)
    else:
        permit, *use = (UUIDS[name] for name in operation)
        try:
            head = consume(ledger, anchor, (permit, use[0] if use else None))
        except (PermissionError, ValueError) as error:
            assert re.search("ID was already consumed|UUID must differ", str(error))
            return None
    return anchor[0] + 1, head


@pytest.mark.parametrize("consume", [_directly, _through_a_lease])
def test_the_ledger_answers_as_the_model_does(tmp_path: Path, consume: Consume) -> None:
    """Both ways to consume accept and refuse as the model does, and the older anchor stays."""
    for number, (run, answers) in enumerate(TABLE["ledger"]):
        folder = tmp_path / str(number)
        folder.mkdir(mode=0o700)
        ledger = ConsumedPermitLedgerV2(folder / "ledger")
        anchor = (0, ledger.initialize())
        for operation, answer in zip(run, answers, strict=True):
            before = ledger.path.read_bytes()
            following = _step(ledger, consume, anchor, operation)
            assert (following is not None) is (answer == "1"), (run, operation)
            if following is None:
                assert ledger.path.read_bytes() == before
            else:
                older = ledger.verify_anchor(record_count=anchor[0], head_digest=anchor[1])
                assert older == following
                anchor = following


def test_the_reviewer_count_answers_as_the_model_does() -> None:
    """Every panel of the table is accepted for the same numbers of required reviewers."""
    store = trust_store("key-a", "key-b", "key-c")
    names = {"0": "assessor", "1": "first", "2": "second", "3": "third"}
    signed = {
        name + key: attestation(reviewer_id=reviewer, key_id=f"key-{key}")
        for name, reviewer in names.items()
        for key in "abc"
    }
    contracts = [contract(reviewers=required) for required in (1, 2, 3)]
    body = subject()
    for panel, answers in TABLE["quorum"]:
        for evidence, answer in zip(contracts, answers, strict=True):
            try:
                validate_original_reviewers(
                    contract=evidence,
                    instant=INSTANT,
                    reviews=tuple(signed[review] for review in panel),
                    assessor="assessor",
                    decision="pass",
                    review_body_digest=body,
                    review_trust_store=store,
                )
                found = "1"
            except ValueError as error:
                assert "distinct verified independent" in str(error)
                found = "0"
            assert found == answer, (panel, evidence.minimum_independent_reviewers)


def test_the_page_names_every_claimed_theorem_and_no_other() -> None:
    """The table of the page and the list of the axiom check hold the same theorems."""
    page = (ROOT / "docs" / "formal-verification.md").read_text(encoding="utf-8")
    documented = re.findall(r"^\| `(Rigor\.[\w.]+)` \|", page, re.MULTILINE)
    assert documented == claimed_theorems((LEAN / "Axioms.lean").read_text(encoding="utf-8"))
    assert len(documented) == len(set(documented)) > 0
