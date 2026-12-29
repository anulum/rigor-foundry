<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — the signed judgement about one attempt of an operation
-->

# Judging an attempt

A coordination hub can record that an operation was declared, approved, carried out and
observed. Somebody who took no part in it then has to say whether that evidence
suffices. `rigor attempt-judge` reads the hub's signed evidence bundle, judges one
attempt and signs a statement about it.

The command and the form of the statement are provisional: their fields can change before
RigorFoundry 1.1.0. The command also needs a hub that records the settlement of an
operation. Synapse Channel does that from version 0.99.82 on.

```sh
rigor attempt-judge --bundle bundle.json --hub-trust trust.json \
  --operation-id op-1 --attempt-id 0123456789abcdef0123456789abcdef \
  --ed25519-key gate-ed25519.pem --ml-dsa-65-key gate-ml-dsa-65.pem \
  --key-epoch 1 --out statement.json
```

| Exit code | Meaning |
| --- | --- |
| 0 | the attempt is admitted, the statement is written |
| 1 | the attempt is refused, the statement is written and names the reason |
| 2 | an input cannot be read or trusted; there is no statement, and the message says why |
| 3 | the evidence is genuine and does not hold what a judgement needs; there is no statement, and the message says what is missing |

The command opens no connection and writes nothing into the hub. It prints the values
that an admission of the hub names: the digest of the bundle, the digest of the
statement, the place of the judged observation and the generation of the rules.

## From the hub to the statement and back

The operator of the hub makes a key for bundles once and gives its trust file to the
judge. After the attempt has ended and somebody has observed its effect, the operator
exports the bundle:

```sh
synapse aef pq-key new --out bundle.key --trust-out trust.json
synapse bundle export hub.db --scope "attempt:op-1:$ATTEMPT" --level full \
  --signing-key bundle.key --suite ed25519+ml-dsa-65/v1 \
  --operator OPS/auditor --acl-policy acl.json --output bundle.json
```

A full bundle shows every row of its range, also those of other tasks. Limit it with
`--from-seq` and `--to-seq`. The range has to reach from the declaration of the operation
to the latest observation of the attempt.

`rigor attempt-judge` then prints `observation_seq`, `evidence_bundle_sha256` and
`statement_sha256`. A seat that holds the grant `operation-admit` gives these three values
to the hub with `synapse operation admit`. The hub opens neither document, so keep both.
The hub's own page on the
[settlement of an attempt](https://github.com/anulum/synapse-channel/blob/v0.99.82/docs/coordination-settlement.md)
describes the steps that follow.

## What is read

The bundle is a `synapse.evidence-bundle.v1` document of the profile `forensic`, at
most 64 MiB, exported at the level `full` with the scope
`attempt:<operation_id>:<attempt_id>` and signed with `ed25519+ml-dsa-65/v1`. The trust
file is a `synapse-signature-trust-v1` document. Take it from the operator of the hub,
never from the sender of the bundle.

Before anything is judged, both signatures are checked, the range has no gap, and every
row has its place in the hash tree. That shows who signed these rows. It does not show
that the rows are true.

The bundle has to hold the declaration with its intent, the approval that opened the
attempt, the opening, the end and an observation that names the attempt.

## When an attempt is refused

The first reason that applies, in this order, is the one that the statement names.

| Reason | Condition |
| --- | --- |
| `rows_out_of_order` | declaration, approval, opening, end and latest observation do not follow in this order |
| `intent_not_the_declared_one` | the attempt was opened for another digest than that of the declared intent |
| `approval_for_another_intent` | the approval names another subject than the declared intent |
| `approval_replaced_before_opening` | another decision about the same intent stands between the approval and the opening |
| `approver_not_independent` | the approver declared the operation or executed one of its attempts |
| `attempt_without_effect` | the attempt was sealed, or its executor reported `not_started` or `confirmed_failed` |
| `observer_not_independent` | the observer declared the operation or executed one of its attempts |
| `observation_not_positive` | the latest observation is not `observed` with `verified` |
| `closed_by_the_hub` | the hub closed the attempt for good |
| `contradicted_after_admission` | an observation contradicted the effect after an earlier admission |
| `observed_effect_not_named` | the observation carries no digest of the effect |
| `observed_effect_differs` | the observed digest is not the declared one |

A decision is a request, an approval or a rejection. Its note may name the digest with or
without `sha256:` and may hold other fields, as the hub reads it too.

The digest of the intent is computed here, from the declared intent, and never taken
from the hub. The observed effect is compared by digest alone:

| Effect | Observed value | Declared value |
| --- | --- | --- |
| `file` | `observed_sha256` | `sha256` |
| `git_publication` | `requested_commit` | `revision` |
| `deployment` with a chain | `slot_artefact_sha256` and `observed_start_artefact_sha256` | `artefact_sha256` |
| `deployment` by report | `observed_revision` | `revision` |
| `migration` | `observed_schema_sha256` | `schema_sha256` |
| `component_state` | `observed_sha256` | `expected_sha256` |

The hub keeps an observed value only when it is a digest of 40 or 64 hexadecimal
digits. A deployment by report whose revision is another word is therefore never
admitted.

## When there is no judgement

A genuine bundle that lacks a row, was made for another attempt or contradicts itself
gives neither an admission nor a refusal, and the command ends with 3. So does an intent
that names compiled rules: this command reads none, so it cannot judge by them. An
attempt whose executor never reported an end belongs here too.

The command ends with 2, and has judged nothing, when a bundle breaks its contract or is
signed by a key that the trust file does not name, when a correction does not fit the
earlier statement, and when a key or a file cannot be read.

## The statement

The statement is an in-toto Statement v1 in a DSSE envelope. Its subject is the judged
bundle, named `<operation_id>:<attempt_id>`, with the digest that the bundle has in its
own contract. The predicate type is
`https://anulum.li/attestations/rigor-foundry.attempt-judgement.v1`, and the predicate
has exactly these members:

| Member | Form |
| --- | --- |
| `schema_version` | `attempt_judgement_predicate.v1` |
| `operation_id` | 1 to 128 of `A-Z a-z 0-9 . _ : -` |
| `attempt_id` | 32 lower-case hexadecimal digits |
| `intent_sha256` | SHA-256 of the canonical form of the declared intent |
| `observation_seq` | the place of the judged observation in the journal |
| `parent_generation` | the generation of the compiled rules; 0 when there are none |
| `verdict` | `admitted` or `refused` |
| `reason` | empty for `admitted`, else one of the reasons above |
| `evidence_bundle_sha256` | the digest of the judged bundle |
| `issued_at_utc` | the time of the judgement, UTC to the second |
| `rigor_foundry_version` | the version whose rules judged |
| `corrects_statement_sha256` | the digest of an earlier statement, or `null` |
| `attester_key_id` | the full stem of the signing key pair |

Both halves of the `rigor_gate` key pair sign the message that the
[conformance statement](cli.md#conformance-statement-signature-provisional) uses. The
digest of a statement is the SHA-256 of the whole envelope as it is written.

A signature grants nothing. Whoever relies on a statement checks

- both signatures, and that `attester_key_id` is the stem of the key that made them;
- the certificate of the key and the revocation list, from its own records;
- that the envelope and the statement are canonical JSON (RFC 8785) of exactly this form,
  and that the subject names the attempt and the bundle of the predicate;
- that the values are those of the bundle and of the admission in the hub.

## Correcting a statement

`--corrects EARLIER` makes the new statement name the digest of an earlier one. That is
refused when the earlier statement is about another attempt or intent, is a correction
itself, has the same verdict or was issued later. The hub keeps one correction for each
attempt, and it has to change the verdict.

## Test vectors

[vectors.json](https://github.com/anulum/rigor-foundry/blob/main/tests/fixtures/attempt-statement-1/vectors.json)
holds signed statements for every verdict and reason, three corrections, and envelopes to
refuse, each with one fault in its signatures or in its form. Three more statements are
flawless in themselves and contradict the evidence in one value: the intent, the place of
the observation or the generation of the rules. Only a comparison with the bundle and
with the admission in the hub finds these. Beside each statement stands
the evidence bundle that it judges, or the name of a
[journal that a development version of the hub wrote](https://github.com/anulum/rigor-foundry/blob/main/tests/fixtures/hub-settlement/settlement_v2_vectors.json).
The public keys of the gate and of the hub are in the file. The private ones were never
kept.
