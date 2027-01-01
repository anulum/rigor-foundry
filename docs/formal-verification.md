<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — what is proved in Lean, and what is not
-->

# Formal verification

Three rules of RigorFoundry are proved in Lean 4: the answer of a condition whose facts are
partly unknown, the ledger of consumed permits and the count of independent reviewers. The
proofs are in `formal/lean` and use Lean's own library alone.

## What is proved, and what is not

The theorems are about a **model** in Lean, not about the Python code. Each model follows one
module statement by statement. A test joins the two, not a proof:

- `lake exe conformance` lets the models answer over small complete domains and writes
  `formal/lean/conformance.json`.
- `tests/test_lean_conformance.py` asks the package the same questions and requires the same
  answers.
- The workflow `formal.yml` computes the table again and fails when it differs from the
  committed one.

A change on either side therefore fails. The domains are:

| Model | Domain | Python |
| --- | --- | --- |
| Conditions | 324 conditions over two facts, each fact true, false, absent or unknown | `condition_evaluation.evaluate_condition_state` |
| Ledger | 313 runs of two or three operations with three UUIDs, on real files, once through the ledger and once through admission leases | `consume` and `recover_torn_tail` of `permit_consumption_ledger_v2` |
| Quorum | 794 sets of up to four reviews by four names and three keys, for one, two and three required reviewers, with real signatures | `assessment_evidence_validation.validate_original_reviewers` |

Outside the models are files, locks, ownership, signatures, time and the parsing of documents.

## Conditions

| Theorem | Statement |
| --- | --- |
| `Rigor.Condition.decision_stays` | A condition that is true or false while some facts are unknown keeps that answer when they become known |
| `Rigor.Condition.unknown_needs_an_unknown_fact` | An unknown answer names at least one fact of the condition that is unknown |
| `Rigor.Condition.complete_facts_agree` | Without unknown facts the answer is the one of `ConditionExpression.evaluate` |

An unknown answer can still have one possible outcome only: `any(a, not(a))` stays unknown
while `a` is unknown, although each value of `a` makes it true.

## Ledger

| Theorem | Statement |
| --- | --- |
| `Rigor.Ledger.every_id_is_spent_once` | No UUID stands twice in a ledger that began empty, whichever of the two fields it stands in |
| `Rigor.Ledger.replay_is_refused` | A UUID that one consumption used up is refused in every later one, in either field |
| `Rigor.Ledger.history_stays` | Consumption and recovery keep every complete row |
| `Rigor.Ledger.recovery_is_recorded` | A recovery adds one row, and that row names what was taken away |
| `Rigor.Ledger.anchor_stays` | A row count with its head stays valid for every ledger that grows out of the first one |
| `Rigor.Ledger.anchor_selects_one_history` | Two ledgers that satisfy the same anchor begin with the same rows, or the hash function has a collision |

The last theorem does not assume that SHA-256 has no collisions, which would be false for a
function with fixed output. It says that another history under the same anchor is one.

## Quorum

| Theorem | Statement |
| --- | --- |
| `Rigor.Quorum.enough_people` | Where every trusted key was enrolled for another person, an accepted assessment was signed by at least the required number of people |
| `Rigor.Quorum.own_reviews_do_not_count` | Reviews under the assessor's name change nothing |
| `Rigor.Quorum.one_key_is_one_reviewer` | One key never satisfies two required reviewers, whatever names it signs |
| `Rigor.Quorum.more_reviews_keep_acceptance` | A further review never takes an acceptance away |

The first theorem rests on the enrolment of the keys, and the package cannot check it. A name
in a review is only what the signer states:

- A person with two enrolled keys counts as two reviewers.
- An assessor who holds an enrolled key and signs under another name counts as a reviewer.

The owner of the trust store has to enrol one key for each person and none for the assessor.
The [standards audit](cli.md) resolves keys and names through a roster of people instead.

## Axioms and checkers

Every theorem depends only on the three standard axioms of Lean: `propext`,
`Classical.choice` and `Quot.sound`. `formal/lean/Axioms.lean` lists the theorems and
`tools/check_lean_axioms.py` reads the answer of Lean. A `sorry`, `admit`, `native_decide` or
an `axiom` of our own fails the check. `leanchecker` then replays the compiled modules through
Lean's kernel.

## Do the theorems notice a change?

A theorem can hold and say less about a definition than a reader thinks.
`tools/lean_mutation_gate.py` changes the definitions of the three models in one place at a
time: a relation, an operator, a constructor, a number, a condition. It takes away a premise, one
side of a joined list or all that a list holds, and lets two alternatives exchange their answers.
It builds the proofs again and, when they still hold, compares what the changed definitions
compute with the table. A change that neither notices fails the workflow, and so does a table
command that gives no answer. A definition without such a place, for example a type of data, is
named in the output. An error that Lean reports in a file outside the package is no result, and the run ends with
status 2.

The theorems alone are not enough. Those about a quorum say that an accepted assessment had
enough reviewers, and not that enough reviewers are always accepted. A model that asks for one
reviewer too many passes them all. The worked examples at the end of each model and the table
notice it. The removals found another gap: a recovery that left no row in the ledger passed every
theorem, until `recovery_is_recorded` forbade it.

Every name of the models has a docstring, and a missing one ends the build.

## Run it

Install [elan](https://github.com/leanprover/elan), or unpack the release that
`python -m tools.lean_release url` names and put its `bin` folder on the path. Then run:

```bash
make proofs
```

`make proof-mutants` runs after it and takes two to three minutes.

After a change of a model, write the table again with
`lake exe conformance > conformance.json` in `formal/lean`.
