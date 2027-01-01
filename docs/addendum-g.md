# Staging conformance evidence

Run from an installed environment with a reviewed scanner export and a checkout
at the exact commit under review. Use a private output parent outside the checkout.

```sh
rigor release-stage --root CHECKOUT --input INPUT.json --output NEW_DIR
```

Exit 0 stages six files. Exit 2 refuses invalid input or an occupied destination.
The command reads committed Git objects. It never contacts a CI provider, edits
the checkout, signs, publishes, or changes package metadata. The older call
`python -m rigor_foundry.addendum_g` with the same arguments still works.

## Making the scanner export

This command writes INPUT.json from files. It opens no connection.

```sh
rigor release-export --root CHECKOUT \
  --claims conformance/claims.json --audit STANDARDS.json --lock LOCK.json \
  --snapshot snapshot.json --jobs ci-jobs.json --profile PROFILE.json \
  --registry REGISTRY.json --standards-profile STANDARDS_PROFILE.json \
  --service-key SERVICE.json --repositories repositories.json \
  --receipt RECEIPT.json --definition ITEM.json --output INPUT.json
```

| Argument | File |
| --- | --- |
| claims | Path of the claims file in the commit, see below |
| audit | Result of `rigor standards-audit`. Its commit is the one that is exported. The name of its repository has to be that of the captures, without the owner and without regard to case |
| lock | The file that `rigor profile-lock` writes, an EffectiveProfileLock of schema 1.2. The repository, its kind and the digests of profile and registry must be those of the audit, and its tools those of the audit's adapter locks |
| snapshot, jobs | Both files of `tools/capture_release_facts.py` for that commit |
| profile, registry, standards-profile | The same files that the audit read. Leave standards-profile out when the audit had none |
| receipt | A signed `completion_receipt.v1`. Supply one for each item |
| definition | The corresponding `work_item.v1`. Repeat for each item in any order |
| service-key | Public `gotm-key-bundle.v1` of the `uwg_service` that signed the receipts |
| repositories | The repository register `registries/repositories.json`, distinct from the standards registry |

Run `standards-audit` with `--dry-run`. Only a rehearsal can use these inputs. The caller
names the key and the register. Their digests identify what the command read. They
establish neither the authority of that key nor the independence of the register.
Production needs separate evidence of the release and an independent root of trust,
including checks of delegation, validity and revocation.

Both Ed25519 and ML-DSA-65 signatures must cover the same canonical statement. The
single subject gives the item id and candidate digest. The signed review record binds
that candidate to the digest of the definition without `definition_sha256`. If the
definition carries its own digest, that value must agree. There must be one final
review at or above every required level, a pass for every acceptance gate and no
failed extra gate. Two receipts for the same item stop the export.

The capture must match one registered Git remote exactly by owner and repository
name, including case. Each receipt must include work for that repository. Other
targets must have their own exact `repo_key` in the definition and the register.
A null remote stays local. The command prints only the number of other repositories
whose histories still need checking.

For the audited repository, the command checks the tree of each named commit in
Git and requires the canonical base to be an ancestor. Work may start in another
checkout, at a commit that this history does not hold. The receipt then has to name
the tree of that working base. In every case it must be the tree of the canonical base. A
shallow history or a graft stops the export. The reader accepts full Git identifiers
of either length. The repository audit currently requires SHA-1.

No earlier release or tag establishes coverage. The count of uncovered commits
therefore starts at **all roots** reachable from the audited commit and includes
that commit and both sides of every merge. Only a commit explicitly named as work
counts as covered. The command prints the count and then each uncovered id on its
own line. Review these gaps even when the command succeeds. They stay out of the
six documents.

Exit 0 writes the file and prints the status of every claim with its reason. Exit 2 writes
nothing and says why. The export is refused when the files name different commits or
repositories, or when a file is not the one that the audit read.

The date is the day in `CHANGELOG.md` of the commit, in the heading
`## [X.Y.Z] - YYYY-MM-DD` for the version of the release. Without exactly one
such heading there is no export. The tag comes last:

1. Audit the release commit and make the documents.
2. Commit the documents and nothing else. `rigor release-commit` checks it, see
   [below](#checking-the-release-commit).
3. Tag this second commit as `vX.Y.Z`. The addresses in the documents point into the tag, so
   the tag has to hold them.

The documents and their signed statement speak about the audited commit, the parent of the
tagged one. When the tag exists already, its history has to hold the audited commit.
Otherwise the version belongs to another release, and the export is refused.

### Claims file

The committed file `rigor.release.claims.v1` has one entry for each control of the lock that
applies. It cannot state a status.

```json
{
  "schema_version": "rigor.release.claims.v1",
  "claims": {
    "uwg-practices/strict-static-typing": {
      "name": "Strict static typing",
      "topic": "static-typing",
      "path": "pyproject.toml",
      "stage": "development",
      "workflow": ".github/workflows/ci.yml",
      "job": "quality"
    }
  }
}
```

`name`, `topic` and `stage` are required. `stage` is development, pilot, production or
release and says when a planned claim is due. `path` is the committed proof. Leave it out
while there is none, and the claim is planned. `workflow` and `job` go together and name the
job by its key in the committed file. `value` is the number in the committed report of a
measured practice.

The status follows from the files:

| Control | Status | When |
| --- | --- | --- |
| Practice | enforced in CI | Every checker row of the practice is `y` and its job succeeded |
| Practice | measured | Every checker row is `y` and the claim has a value |
| Standard | that of the standards profile | The profile names the proof with its present digest |
| Both | planned | Anything of this is missing, or the lock has a missing adapter or a waiver |

A checker row can leave a language of the source out, as
[the audit result says](cli.md#languages-that-a-row-leaves-out). The practice is then proven
only for the languages that every one of its rows judges, and the claim names them. The
table says `enforced in CI for Python`. When no language is left, the practice is planned.

The lock and the audit have to agree. The command refuses a lock that applies a control the
audit rules out, or leaves out one that the audit applies or leaves open.

A job counts when every instance of it succeeded in the newest push run of the workflow for
the commit. A run of another event does not count. A claim that names a job which failed or
was skipped stops the export, also where the status does not need the job. So does a claim
that the audit contradicts.

## Scanner export

Supply a UTF-8 JSON object with unique keys. All digests are lowercase hexadecimal
SHA-256. Use the same repository and full Git commit ID throughout.

| Key | Required value |
| --- | --- |
| repository | GitHub owner/name matching the project name, or bound to it by a committed manifest as described below |
| package | Required when the package and repository names differ. Use the exact package name from the manifest. The release exporter supplies this field automatically. |
| visibility | public or private. A LicenseRef project needs private staging, see [below](#a-public-project-under-its-own-licence) |
| settings_snapshot | The settings snapshot of the same repository and commit, in the second form or the third. It has to agree with visibility. Required for a public LicenseRef project |
| date | ISO calendar date |
| deployable_and_sellable | Boolean regulatory trigger |
| rehearsal | Boolean. The exporter accepts only dry runs and writes `true` |
| targets | The external standards that the repository holds only as targets, each by its public name, with `open` or `not applicable yet`. COMPLIANCE.md lists them after its table and states none of them as reached. A target that was reached is a claim with its proof. The release exporter takes them from the publication block of the audit result |
| inputs | The exporter records the SHA-256 of the raw files, including `service_key_sha256`, `repositories_sha256` and `definition_1_sha256`, `definition_2_sha256` and so on in argument order. An absent optional file has a null digest. The statement binds `inputs` through the digest of the whole document |
| receipts | Nonempty array of SHA-256 digests of the canonical JSON receipts, in argument order |
| lock | Complete serialised EffectiveProfileLock |
| scan | Object with repository, revision, lock_digest and claims |
| ci | Object keyed by control for exactly the CI-backed claims |

The checkout supplies `pyproject.toml`. Its `[project]` table gives the name, version
and string licence. If the table is absent, the generator reads these fields from
`[package]` in the root `Cargo.toml`. When both tables exist, their names, versions
and licences must agree. An incomplete table stops generation.

### A repository without a package

A repository can have releases and no package, such as a specification or a foundation.
When no committed file states a package, two files that already describe the release take
the place of a manifest:

| Field | `CITATION.cff` | `codemeta.json` |
| --- | --- | --- |
| version | `version` | `version`, the same text |
| licence | `license`, one identifier of the SPDX list | `license`, the address `https://spdx.org/licenses/` followed by the same identifier |
| name | not read; the title is for people | the repository in `codeRepository`, `https://github.com/OWNER/NAME` |

The generator stops when the two files disagree, when one of them lacks a field, or when
`codeRepository` is not the repository of the scan. A `repository-code` in `CITATION.cff`,
and a `url` or `repository` there that leads to GitHub, have to name the same one. A licence
of the project's own (`LicenseRef-`) has no address in the SPDX list and is refused. Several licences in `CITATION.cff` are a
choice between them, and the documents cannot state a choice. `pyproject.toml` itself stays
required, because it holds the settings of the tools.

The rest of a release stays the same: a dated section in the changelog and a tag that holds
the documents.

A repository with a package is never read this way. The generator stops and names the file
when any folder but `.github` holds one of these:

* `Cargo.toml`, `go.mod` or `setup.py`;
* `pyproject.toml` with `[project]`, `[build-system]`, `[tool.poetry]` or `[tool.uv.workspace]`;
* `setup.cfg` with `[metadata]`, or `package.json` without `"private": true`;
* `Project.toml` of Julia with `name` and `uuid`;
* a lakefile at the root. One in a folder builds proofs about the repository.

A manifest that cannot be read counts as one that states a package.

### The name of the package and the name of the repository

The repository comparison ignores case and treats runs of hyphens, underscores
and dots as one hyphen. If the package name still differs, a committed manifest has to
name the repository. The owner's name in front of the package name is not enough. A
package named `example-atlas` belongs to the repository `example/atlas` when one of these
says so:

* **A source link in `pyproject.toml`**, such as
  `Repository = "https://github.com/example/atlas"` under `[project.urls]`. The label is
  one of `Source`, `Repository`, `Source Code` and `GitHub`, compared by the
  [Python packaging specification](https://packaging.python.org/en/latest/specifications/well-known-project-urls/).
  A link into a folder of a repository, or to another host, does not count. When the
  links name another repository on GitHub, or more than one, the generator stops.
* **The only `[[bin]]` in `Cargo.toml`**, for a package without such a link. Its name must
  match the repository under the rule above, here `atlas`.

The scanner export then records `"package": "example-atlas"`.

### The other files of the checkout

In `README.md`, put `<!-- logo-block:start -->` before the logos and
`<!-- logo-block:end -->` after them. The generator places the Standards section
between `<!-- standards:start -->` and `<!-- standards:end -->` immediately
before the logo block. Keep the text and data mining reservation after the logos.
Older documents with one centred HTML logo block retain their existing format.

A foundation repository can have a Standards section written by hand, with the comment
`<!-- tier0v2:hand-written pending-regeneration -->` as its first line. The first release
documents replace that section, remove the comment and put the logo comments around the
centred logo block behind it. Nobody has to prepare the file.

The checkout also supplies `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md` and
`REUSE.toml` with explicit annotation sections. Each path
rule links to its source line. Review the REUSE audit separately. A project under
several licences joins them with AND, and an annotation has to declare each one. A
choice with OR, an exception and brackets are refused. A LicenseRef licence counts
also as one of several.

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
* A practice that is proven only for a part of the source has languages, a list of names
  such as python and rust. The table writes them after the status. Leave the key out when
  the practice covers the whole source. A standard and a planned row cannot have it.
* Planned rows require stage from development, pilot, production or release. They
  cannot have path or sha256, and the tables show no proof for them.
* For conformance-tested and enforced in CI provide a CI object with repository,
  revision, workflow, workflow_sha256, job, conclusion and url. Use a workflow
  under .github/workflows, its committed job ID, success and a GitHub Actions
  run URL ending in /job/ followed by a positive numeric ID.

### A public project under its own licence

A licence that SPDX does not list is written as LicenseRef and a name. The documents of
such a project stay in private staging. They may be public only when the repository
already is:

* `settings_snapshot` is a snapshot of the same repository and commit, in the second form
  or the third, and says `public`. Every other value, a missing snapshot, the first
  snapshot form and a snapshot of another commit are refused.
* The commit holds the text of each such licence in `LICENSES/<name>.txt`, and it is not
  empty.
* The README does not call the project open source, and no claim has that topic. The
  command finds the plain statements, such as "is open source" and "an open-source
  project". It cannot find every wording, so read the README yourself.

Each of the six files then names the licence. README.md, COMPLIANCE.md and PRACTICES.md
link its text, discoverability.json and software.jsonld have a `license` field, and the
statement holds it in its predicate.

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

Sign the exact statement bytes with the authorised hybrid key.
[`rigor conformance-sign`](cli.md#conformance-statement-signature-provisional) does it
from the staged directory.
Use rigor_foundry.addendum_g.generate(root, trusted_document) afresh for the
expected mapping. Read the six candidate files as bytes into staged. Invoke
rigor_foundry.conformance.verify_release(expected, staged, envelope,
verify_hybrid=trusted_verifier) with the detached DSSE bytes. The host supplies
the verifier independently of the export. It must require both Ed25519 and
ML-DSA, the current authorised role and trust epoch, reject dry runs and
withdrawn keys, and return the verified media type and payload bytes.
Any exception blocks release. The unsigned staging command alone cannot
satisfy this check.

### Checking the release commit

An audit speaks for a release only when the tagged commit is the audited one and its
documents. This command compares the two commits. It reads committed Git objects, opens no
connection and writes nothing.

```sh
rigor release-commit --root CHECKOUT
rigor release-commit --root CHECKOUT --tag vX.Y.Z
```

Run the first form before the tag is made. It reads `HEAD`, and `--revision` names another
commit by its full ID. The second form reads the commit of a tag. The checkout needs the
audited commit, so a clone with one commit is not enough.

A release has two checks, in this order:

1. **Before the tag**, `rigor release-commit` compares the two commits.
2. **Before the publication is approved**, `verify_release` checks the signed envelope as
   described [above](#release-verification).

Exit 0 names both commits and the documents that differ. Exit 2 refuses the commit when one
of these fails:

* The commit holds `conformance.intoto.json`, and the statement binds the bytes of the other
  five documents at the root of the commit.
* The only parent of the commit is the commit that the statement names. A merge, or a
  commit in between, is refused.
* No other file is new, changed or removed, and no document changes its mode or is a link.
* `README.md` differs in its generated section alone.
* The tag, when it is given, is `v` and the version of the statement.
* The documents are not those of a rehearsal.

A tag of RIGOR-FOUNDRY itself goes through the same command: its release build stops when
the tagged commit holds the statement and the command refuses it.

The command does not read the signature of the statement. Somebody without the key can make
a statement that fits another commit, so the release verification above stays necessary.

Keep the signed envelope outside the commit, because it is made after the commit that it
speaks for. Publish it with the release under the name `conformance.intoto.dsse.json`. A
release host fetches this name and stops when the file is absent.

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
bytes in `predicate.files`. It also records `Cargo.toml` and `pylock.toml` when
present in that commit, and `CITATION.cff` and `codemeta.json` for a repository without a
package. A tracked directory or symbolic link at any of these paths stops
generation. Uncommitted changes do not affect the statement.

A consumer that requires a lock must reject an absent digest. Verify
each digest against the bytes used for the build.
Keep the independently authenticated wheel digest and installation tests.
These source digests alone cannot establish which build produced a wheel.
