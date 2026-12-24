# Staging conformance evidence

Run from an installed environment with a reviewed scanner export and a checkout
at the exact commit under review. Use a private output parent outside the checkout.

```sh
python -m rigor_foundry.addendum_g --root CHECKOUT --input INPUT.json --output NEW_DIR
```

Exit 0 stages six files. Exit 2 refuses invalid input or an occupied destination.
The command reads committed Git objects. It never contacts a CI provider, edits
the checkout, signs, publishes, or changes package metadata.

## Scanner export

Supply a UTF-8 JSON object with unique keys. All digests are lowercase hexadecimal
SHA-256. Use the same repository and full Git commit ID throughout.

| Key | Required value |
| --- | --- |
| repository | GitHub owner/name matching the project name |
| visibility | public or private. LicenseRef projects require private staging |
| date | ISO calendar date |
| deployable_and_sellable | Boolean regulatory trigger |
| rehearsal | Boolean. True when a standard pack of the lock has no production signature |
| receipts | Nonempty array of completion receipt digests |
| lock | Complete serialised EffectiveProfileLock |
| scan | Object with repository, revision, lock_digest and claims |
| ci | Object keyed by control for exactly the CI-backed claims |

The checkout supplies pyproject.toml with project name, version and string
licence, README.md with one centred logo block, LICENSE, SECURITY.md,
CONTRIBUTING.md and REUSE.toml with explicit annotation sections. Each path
rule links to its source line. Review the REUSE audit separately. A project under
several licences joins them with AND, and an annotation has to declare each one. A
choice with OR, an exception and brackets are refused. A LicenseRef licence needs
private visibility, also as one of several.

Provide exactly one claim per applicable control. Each has control, category,
name, topic and status, and each except a planned one has path and sha256. Use
reviewed public names, lowercase topic slugs and repository-relative evidence paths
to regular committed files. A name has at most 120 characters: letters, digits, spaces
and `.,:/&#+()-`, as in ISO/IEC 29110. An address is refused.
Control IDs stay out of the rendered tables. Only planned rows may have
unresolved adapters or waivers.

* A standard uses certified, conformance-tested, implements, aligned or planned.
  A certificate requires a committed PDF or PEM and independent validation.
* A practice uses enforced in CI, measured or planned. Supply openssf and ssdf as
  the standards registry holds them, each an object with ids and no_counterpart.
  The identifiers are written as in their source, such as test and PW.8.2. A
  practice without a counterpart has empty ids and says why in no_counterpart, and
  the table prints the reason. For measured rows provide a numeric
  value string matching the committed JSON report's value field. Supported
  suffixes are %, ms, s and bytes with a space before alphabetic units.
* Planned rows require stage from development, pilot, production or release. They
  cannot have path or sha256, and the tables show no proof for them.
* For conformance-tested and enforced in CI provide a CI object with repository,
  revision, workflow, workflow_sha256, job, conclusion and url. Use a workflow
  under .github/workflows, its committed job ID, success and a GitHub Actions
  run URL ending in /job/ followed by a positive numeric ID.

### Rehearsals

A lock made from packs with a rehearsal signature proves nothing, but its files look like
the real ones. With `rehearsal` set to true, every one of the six files says so. README.md,
COMPLIANCE.md and PRACTICES.md begin their generated part with a notice.
discoverability.json has the field `rehearsal`, software.jsonld has `creativeWorkStatus`,
and the predicate of the statement has `rehearsal: true`. The release verification refuses
such a set, whatever its signature says.

## Release verification

Review README.md, COMPLIANCE.md and PRACTICES.md together. discoverability.json
suggests topics, package and CodeMeta keywords and project links assuming a
v-prefixed release tag. Verify link targets before adoption. software.jsonld
lists tested or certified standards. conformance.intoto.json binds the other
five files and the canonical input digest.

The release host must authenticate the scanner, lock authority, receipts, CI
results, evidence semantics, audience and current revision independently.
A matching digest or URL alone cannot establish these facts. Keep private
artifacts and their attestations within the same access boundary.

Pass the exact statement bytes to the authorised hybrid signing service.
Use rigor_foundry.addendum_g.generate(root, trusted_document) afresh for the
expected mapping. Read the six candidate files as bytes into staged. Invoke
rigor_foundry.conformance.verify_release(expected, staged, envelope,
verify_hybrid=trusted_verifier) with the detached DSSE bytes. The host supplies
the verifier independently of the export. It must require both Ed25519 and
ML-DSA, the current authorised role and trust epoch, reject dry runs and
withdrawn keys, and return the verified media type and payload bytes.
Any exception blocks release. The unsigned staging command alone cannot
satisfy this check.

### Selecting a committed snapshot

A host can pass the same full commit ID as the keyword argument
`revision` to `inspect_repository` and `generate`. Without that argument,
each call resolves HEAD independently. The scan and CI records must still
identify the selected commit. Package names compare case-insensitively,
with runs of dots, hyphens and underscores treated alike. Repository and
revision identifiers on evidence must match exactly.

For a REUSE annotation with several identifiers, the report lists each
one at its shared source line. The list preserves the declared identifiers
without inferring an SPDX operator or granting any additional permissions.

### Build inputs in the statement

The statement records the SHA-256 of the exact committed `pyproject.toml`
bytes in `predicate.files`. It also records `pylock.toml` when present in
that commit. A tracked directory or symbolic link at either path stops
generation. Uncommitted changes do not affect the statement.

A consumer that requires a lock must reject an absent digest. Verify
both digests against the bytes used for the build before accepting a pair.
Keep the independently authenticated wheel digest and installation tests.
These source digests alone cannot establish which build produced a wheel.
