# 1.0 stable compatibility contract

RigorFoundry carries one digest-bound compatibility manifest targeting
`1.0.0`, the version declared by the current source metadata. Retrieve it from
an installed wheel without consulting the source tree:

```console
rigor contract
```

or from Python:

```python
from rigor_foundry import stable_contract_manifest

manifest = stable_contract_manifest()
```

Source version, compatibility target and publication state are separate. The
manifest defines the frozen contract in this source tree. Publication requires
the release gates and explicit owner authorisation; verify an installable
version in the [public registry](https://pypi.org/project/rigor-foundry/). Its
SHA-256 `contract_digest` covers every field except the digest itself.

## What is frozen

The contract binds three different surfaces instead of treating package import
success as universal compatibility:

1. **Stable Python imports.** Eleven package-level names have exact runtime
   object, kind, module, and qualified-name checks. Other exported Python names
   remain explicitly provisional even when their serialised records are stable.
2. **CLI spellings.** The manifest records the frozen commands, options and
   positional names. CI checks the installed parser against the frozen set
   and individually declared provisional commands and options. Unexpected
   additions, missing spellings and renamed arguments fail the check.
3. **Serialised protocols.** The manifest names exact schema identifiers
   and versions, including reports, reviews, policies, anchors, campaigns,
   packs, maturity, enforcement, offline verification, CRA evidence, SARIF,
   OSCAL, remediation, provenance, work records, and adapter evidence. An AST
   guard requires every production `*_SCHEMA_VERSION` declaration to have an
   explicit classification: frozen, version-pinned provisional, or individually
   justified outside the frozen interchange. A serializer/parser using a bare
   string `schema_version` cannot evade the named inventory. Host-held proofs,
   private coordination formats, aliases and provisional candidate records
   outside the frozen set are named with their reasons in the test contract.

The manifest is authoritative for the exact command and schema inventory. The
human documentation for each command or schema continues to define semantic
preconditions, field meanings, authority boundaries, and failure modes.

The `sbom-import` options `--statement-sha256` and `--image-manifest-sha256`
belong to the provisional [OCI SPDX profile](cra-reporting.md#import-an-oci-image-statement).
The original `sbom-import` spellings remain frozen.

The `import-sarif` and `verify-import` commands and their options are
individually declared provisional outside the frozen manifest, and so are the
`rigor.import-report.v1` report and the `rigor.executed-sarif-binding.v1`
binding record; see
[Third-party SARIF import](sarif.md#third-party-sarif-import).

The `lockfile-integrity` command and its options are individually declared
provisional outside the frozen manifest, and so is the
`rigor.lockfile-integrity-report.v1` report; see
[Lockfile integrity rules](lockfile-integrity-rules.md#the-report).

The identity-bearing semantic key-policy wire at version `2.0` is explicitly
provisional and separately version-pinned. The frozen
`verification-key-policy` wire remains `1.0` with its original fields.
Supplying an enrolled semantic identity selects the new record and changes
its digest; this does not change the frozen manifest or enrol a live key.
See [public API stability](api-stability.md) for the consuming role boundary.

The inventory-domain, inventory-baseline, maintained-surface, maintained-inventory,
fact-observation, fact-context, task-context and remediation-task-binding
declarations are explicitly provisional at `1.0` and individually version-pinned.
They do not extend the frozen manifest. Their source verification and authority
boundaries remain defined in [maintained contexts](maintained-context.md) and
[task contexts](task-context.md).

The effective-profile lock schema `1.2`, which binds the facts of a repository, is
provisional and individually version-pinned. The frozen schemas `1.0` and `1.1`
keep their fields and their digests.

The `source-universe-entry` declaration is also explicitly provisional at
`1.0`, individually version-pinned outside the frozen manifest. Its
[actual source owner](source-universe.md) reuses existing original HTTPS
capture, native pin and discovery receipt formats without changing their
versions, fields or owning digests.

The [explicit rule declarations and qualitative contracts](common-policy.md)
are also individually version-pinned provisional schemas. `RuleScope1`,
`SemanticDecision1`, `AtomicRule1`, `ReviewRoleRequirement1`, `ReviewPolicy1`
and `EvidenceRequirement1` use `1.0`; `EvidenceContract2` and
`ControlDefinition2` use `2.0`. They do not change the frozen manifest.
The new original-component reader retains existing control, numeric evidence, authority, freshness,
adapter and reviewer identity-policy bytes and owning digests. An adapter's
reference-only format binding does not add a schema field to the original wire.
`LegacyControlBinding1` is separately version-pinned provisional at `1.0`.
Its bounded original-pack reader retains the complete original `StandardPackV2`
`2.0` wire and signature; the membership relation does not migrate legacy controls.
`InvalidatorObservation1`, `FreshnessProof1` and the independent evidence-subject
preimage are separately version-pinned provisional at `1.0`;
`EvidenceReference2` is provisional at `2.0`. Their actual original owner proofs
and freshness policies keep their existing wire versions. The original numeric
evidence reference and assessment consumers remain unchanged.

`PolicyHold1` is separately version-pinned provisional at `1.0`. Its exact
seven-field declaration preserves bounded hold provenance; parsing does not
authenticate applicability, clear a hold or admit a selected policy.

The packaged reviewed CWE mapping, `cwe_mapping.json`, is separately version-pinned
provisional at `1.0`. Only RigorFoundry's own loader reads it, and it does not extend
the frozen manifest. The [SARIF export](sarif.md) that carries its CWE taxonomy keeps
SARIF version `2.1.0`.

`ExtractorRegistryV3` and `EffectOperationsV3` are separately version-pinned
provisional at `3.0`. Their complete candidate metadata does not add a supported
effect handler or change original v2 catalogues, digests or selected consumers.

`QualityProjectionRowV3` is separately version-pinned provisional at `3.0`.
Its original and qualitative cases preserve their actual control generations;
complete row/control binding does not select a lock or authenticate decisions.
`SelectedControlAssessment2` is separately version-pinned provisional at `2.0`.
Its original evidence reference binding `1.0` adds no legacy schema header;
review-attestation references keep schema `2.0`, the original complete owning
digest and the unchanged `rigor-foundry.reviewer-attestation.v1` domain.

Audit report `1.4`, from 2026-11-26, adds one field, `related_anchors`: a
sorted, unique list of `{candidate_id, role, anchor}` naming a second exact
blob span for a candidate, such as the `go.mod` line a `go.sum` candidate stands
for. The report digest binds it; candidates and their identifiers are unchanged,
and so is every record that embeds a candidate, `work-record` `1.0` included.
The `1.3` reader is retained as `audit-report-legacy` for historical reports in
`report-diff`.

Report diff `1.1`, from 2026-11-29, adds the digest-bound fields
`related_compared` and `related_changes` for related-anchor changes of retained
candidates. Both inputs must use audit report `1.4` for this comparison. The
`report-diff-legacy` reader keeps schema `1.0` replayable with its original
fields and digest. Operator anchor-match documents continue to use schema `1.0`.

Remediation authority `1.1` and remediation executor `1.1`, from 2026-12-27, each add one
digest-bound field, `authority_notice` and `execution_notice`, that states what the
[record](remediation-executor.md#the-notice-in-each-record) does not do. The readers keep
schema `1.0` under `remediation-authority-legacy` and `remediation-executor-legacy`, with
its original fields and digests. Budgets, step outcomes and lane executions have no new
field and stay at `1.0`.

## Compatibility rules

- A published schema identifier is never reinterpreted. An incompatible wire
  change requires a new identifier, an explicit migration, and a retained old
  reader for the supported major line.
- Stable Python names and CLI spellings are not removed or incompatibly rebound
  within the 1.x line.
- A stable surface must remain available while deprecated. Removal within the
  same major line requires at least two intervening minor releases; an explicit
  new major may remove it.
- Additive CLI options, commands, schemas, and stable Python names still require
  an intentional contract update and compatibility review. They are not
  admitted by parser drift.
- Provisional Python imports require an explicit changelog entry before an
  incompatible change. Consumers should pin the package and the relevant
  schema rather than infer stability from importability.

There are no deprecated stable Python imports or CLI commands in the frozen
1.0 contract.

## Boundaries

Compatibility is not correctness, legal conformity, or operational authority.
The contract does not turn a candidate into a defect verdict, make CRA evidence
an authority submission, authorise remediation or fleet activation, or make an
unavailable dependency pass. Schema compatibility also does not override
signature, digest, freshness, trust-policy, or exact-Git-object checks.

The contract intentionally says nothing about GitHub-hosted runner image or
`setup-python` artifact provenance beyond the repository's existing pins. That
external residual remains separately tracked and cannot be closed by a local
manifest.
