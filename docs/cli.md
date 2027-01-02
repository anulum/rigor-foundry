# Command-line interface

## Compatibility manifest

```console
rigor contract
```

Print the deterministic, digest-bound 1.0 Python, CLI, and
serialised-schema compatibility contract. The command reads no repository,
performs no network access, and writes no files. See the
[1.0 stable compatibility contract](stable-contract-1.0.md) for the stability,
deprecation, and migration rules. Source metadata declares `1.1.0`; the
installed command reports the version of the package actually installed.
Publication requires separate release gates and owner authorisation.

Install from a verified source checkout during the migration:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/bootstrap.txt
.venv/bin/python -m pip install --require-hashes --no-build-isolation -r requirements/ci.txt
.venv/bin/python -m pip install --no-build-isolation --no-deps -e .
.venv/bin/rigor --help
.venv/bin/rigor --version
```

`rigor --version` prints the canonical package identity, for example
`rigor 1.1.0` for this source version, without requiring a subcommand.

The distributed GitHub Action and pre-commit hook invoke this same installed
CLI with explicit paths. They expose observe, ratchet, and zero gate modes but
do not expose `promote --apply`; see [Consumer integrations](integrations.md).

## Repeated scans in one process

Consumers that call the scanner more than once in one Python interpreter can
reuse bounded facts after parsing Python with current warning settings. Each scan reads current Git,
worktree and ignored evidence and rebuilds cross-file findings. Independent
`rigor scan` processes start with empty observation storage. See
[Repeated Python architecture scans](architecture.md#repeated-python-architecture-scans).

## Adopter preflight

Run `rigor doctor --root /path/to/repository` to check the installed package,
trusted Git, tracked policy, Bubblewrap and declared native adapter descriptors.
Use `--policy` and the Git trust options from `rigor scan` to diagnose the same
configuration. The command reads the repository and prints JSON without
creating files in it. The sandbox check runs a fixed no-op inside the normal
native isolation boundary. Repository-declared adapter commands are not run.

Each check reports its status, whether it is required, and an observation or
remediation. An unavailable Git inventory leaves policy and sandbox checks
unassessed. A missing tracked policy is reported even when the scanner can use
portable defaults. The exit status is 1 if any required prerequisite is
unresolved and 0 otherwise. Sandbox availability is required when the tracked
policy declares a required native adapter. Descriptor readiness covers local
resolution and tracked inputs. Actual audit execution produces its own evidence.

## Explicit output files

Explicit output paths must be new files below existing directories. Existing
files and symbolic links are refused without overwriting their contents.
Invalid UTF-8 is refused before creating an output file.

On POSIX, an interrupted or failed write can leave an empty or partial file.
The command still fails; file existence alone does not prove that a report is
complete. Inspect retained files before removing them, and use a new filename
for a retry. Failure cleanup preserves directory entries because another
process may have replaced the original output. On Windows, the native writer
can discard its own created object through the retained file handle.

## Conditions with partial observations

The provisional module command
`python -m rigor_foundry.condition_evaluation_cli --expression expression.json
--observations observations.json` evaluates the existing condition language over
explicit known, absent and unknown observations. It returns distinct true,
false and unknown states and never grants effects. See
[Conditions with partial observations](condition-evaluation.md) for the exact
operand/result versions, input restrictions and exit codes. This separately
versioned module command does not change the frozen `rigor`1.0 inventory.

## External source provenance

`source-capture` records already-retained HTTPS response bytes under an exact
retrieval policy. It does not perform or authorise network access.
`source-verify` deterministically verifies one advisory, version, standard, or
content-digest claim against the exact capture and payload. See
[Verified external source provenance](source-provenance.md) for the complete
contract and examples.

`scan-provenance` runs the static scan and attaches a separate record for
hash-locked distribution attestations and source-bound Scorecard checks.
It uses a local profile whose SHA-256 you supply independently. Install the
`provenance` extra to verify PyPI Publish and SLSA signatures. A successful
command writes both the audit report and the individual evidence outcomes.
See [offline dependency provenance](source-provenance.md#offline-scan-with-signed-distribution-evidence)
for the profile fields and command example.

## Offline evidence verification

`rigor verify --bundle BUNDLE.json --trust-policy TRUST.json --at TIMESTAMP
[--output RESULT.json]` verifies signed reports, review attestations,
StandardPacks, model-alias collapse, key lifecycle, expiry, and explicit
unavailable evidence using only local supplied bytes. The separate trust
policy is caller-selected and cannot be replaced from inside the evidence
bundle. `--at` is mandatory UTC so the result is deterministic.

Signed audit reports in schemas 1.3 and 1.4 can be verified in one bundle.
Replay uses each report's original digest and signature.

Exit status is zero only when every entry verifies, one for a parseable
invalid/stale/unavailable result, and two for malformed or unsafe input. See
[Offline evidence verification](offline-verification.md) for schemas,
signature domains, input restrictions, and the assurance boundary.

## Explicit adopter bootstrap

`rigor bootstrap` creates one new trackable policy and one new Git-ignored
canonical TODO. It requires explicit `--policy`, `--todo`, `--review-ledger`,
`--source-root`, and `--test-root` values and never guesses or overwrites them.
Parents and source/test roots must already exist without symlink components.
The TODO and review-ledger paths must already be ignored; the policy must not
be ignored or tracked. Repeat root options for multi-root repositories.

The generated observe-mode policy marks every domain required. Missing portable
or native coverage therefore remains visible until the adopter records an
evidence-backed applicability decision. See [First repository](getting-started.md)
for the complete workflow and failure boundary.

## Offline CRA preparation

`cra-bootstrap`, `vuln-register`, `vuln-timeline`, `cra-draft`, `cra-receipt`,
`cra-skip`, `user-notice`, and `cra-status` implement the prepare-only CRA
reporting workflow. `sbom-import` and `sbom-status` add imported-inventory and exact
Git-drift evidence. The explicit OCI SPDX profile binds an original in-toto
statement to the selected image manifest and reads its directly contained
packages. See [OCI image statements](cra-reporting.md#import-an-oci-image-statement).
`vuln-register` accepts a complete content-bound offline
OSV adapter bundle as awareness evidence, but still requires separate explicit
active-exploitation evidence. The commands retain append-only evidence below
`.rigor/cra/` and contain no network client. A receipt binds operator-supplied
evidence after an external manufacturer action; it does not prove submission
or authority acceptance.
`advisory-draft`, `advisory-publish`, and `advisory-delay` add append-only
fixed-vulnerability advisory evidence without publishing. Publication and
delay evidence remains under the repository root because replay binds its
relative path and current bytes. `cra-pack` emits the fixed CRA StandardPack
using a caller-supplied Ed25519 signing key; the key is never retained. Policy
schema 1.4 explicitly activates CR001–CR006, while schema 1.3 and
absent/not-applicable CRA blocks remain inert.
See [Offline CRA Article 14 preparation](cra-reporting.md) for exact commands,
deadline semantics, payload partitions, exit codes, and legal-claims boundary.
See [CRA readiness rules and StandardPack](cra-rules.md) for policy activation,
rule verification, pack signing, campaign integration, and the enforcement
prohibition.

## Tier 0 v2 repository audit (provisional)

```bash
rigor tier0-audit --profile enterprise_repository_tier0_profile.json \
  --repository path/to/repository --kind flagship \
  --snapshot mirror-snapshot.json --decision-record OWNER_DECISION_x.md \
  --evidence-root path/to/evidence --baseline earlier-tier0.json --out tier0.json
```

The provisional `tier0-audit` command audits one repository against the ratified
repository profile and emits a `rigor.tier0.v4` result. The result has one cell per
profile row (all 133), the status counts, and the digests of the inputs it used. It
also has the digest of the audit rules (`rules_sha256`) and, under `core_stage`, what
started the core rows and the languages of the first-party source. Under
`unjudged_languages` it names
[the languages that a row leaves out](#languages-that-a-row-leaves-out).
The command runs on Windows too, and the same commit with the same tags and inputs gives the
same result there as on Linux, byte for byte.

- **The profile** is read from the path given and refused unless its SHA-256 is the
  pinned digest. `--profile-sha256` names another digest for another revision.
- **The kind** (`--kind`) is the place of the repository in the audit: `flagship`, `member`
  or `profile`, the last one for the repository that shows an account's profile. Only P12
  reads it, and results of two kinds are not compared. Without the option the audit takes
  `flagship`, and the result has `"kind_stated": false`: such a value is no classification.
- **The repository** is read at `--revision`, or at `HEAD` when that is omitted.
  Its own `v*` tags decide whether it is released. A tag counts when its commit shares at
  least one commit with the audited history. A repository that started again from a new
  first commit can still hold the tags of the one before it: these do not count, and
  `unrelated_release_tags` names them. In a shallow clone every tag counts, because its
  history cannot be ruled out.
- **The GitHub mirror's settings and the PyPI state** come from a captured
  file of schema `rigor.tier0.snapshot.v1`, `v2` or `v3` (`--snapshot`). The
  command makes no network call. Without a snapshot nobody read these facts.
    - A row that depends on a fact which nobody read is `check`, and never `y`, `gap` or
      `n/a`. For example, R21 is `n/a` only for a package that is known not to be on PyPI.
      A row stays a `gap` when another part of it is known to fail.
    - Rows whose stage is not known to have started stay `pending`: the publication rows
      without a known visibility, F11 and F30 without a mirror, and the release rows
      without a `v*` tag, files of a release on the mirror or a known publication.
    - A field that the file leaves out was not read. `null` is refused.
    - P02 needs both a named required check and a repository topic, along with the
      other mirror settings. An empty list or one containing only blank names leaves
      a gap. When the snapshot omits topics and the other settings pass, P02 stays
      `check`.
    - P09 and P14 read the documents of the last release, which `conformance.intoto.json`
      in the same commit has to bind by their digests. A page written by hand, a changed one
      and one of a rehearsal leave a gap. The statement carries no signature here, so the
      rows show what the generator wrote, and not who ran it.
        - P09 is `y` when PRACTICES.md names the commit and the lock of that release and
          every practice that is `enforced in CI` links the job of a run in the same
          repository. The generator takes only a job that succeeded on the audited commit.
          The audit makes no network call and does not open the run.
        - P14 is `y` when the topics are exactly those of discoverability.json, the package
          links both pages and a page or template of the documentation site holds the data
          of software.jsonld in a script of the type `application/ld+json`. Without it, or
          with other data, the row is `check`, because the site may add it when it is built.
          A repository without a site needs none.
    - P08 and P12 are at most `check` today, so they keep a publication open. P08 waits for
      the signature of COMPLIANCE.md under a gate key that is certified from the owner's
      root; a key that only the repository names proves nothing. P12 waits for a rule that
      reads the ecosystem aggregate.
    - R19 looks for the descriptor of an RO-Crate in the tree and in `release_files`, the names
      of the files of the newest release. A crate that describes the files of a release is made
      after its commit. Without a descriptor in either place R19 is `check`.
    - The second form has the same facts and two more fields, both required:
      `repository` (`owner/name` on GitHub) and `revision` (the full commit identifier).
    - The third form is the second one that may also hold `release_files`. The other two refuse
      the field.
    - The command refuses a snapshot whose `revision` is not the audited commit. It does
      not compare `repository`, because a local checkout does not prove its name on
      GitHub.
    - `python -m tools.capture_release_facts` writes such a file from a checkout of this
      repository. See [Capturing the facts of a commit](#capturing-the-facts-of-a-commit).
- **The repository profile** (`--repository-profile`, the file that `standards-audit` reads)
  states with `deployable_and_sellable` whether the software is for sale. The audit reads
  this field alone, compares the name of the repository, and records the digest of the
  file. P13, the handling of vulnerabilities in sold software, depends on it.
    - With `true`, P13 is `y` when the handling is in place and otherwise a `gap`.
    - With `false`, P13 is `n/a`, also after a release.
    - Without the field or the file, P13 is `n/a` before the first release. After it P13 is
      `y` when the handling is in place and otherwise `check`.
    - The row also needs a determined role under the Cyber Resilience Act. The audit does not
      read the role, so a `gap` can also mean that it is still to be determined.
    - The scope domains and the kind of the profile are not checked here, because only a
      standards registry has their names.
    - The result explains two answers under `row_notes`, and so do the SARIF message and the
      comparison with an earlier result. A `check` says that nobody made the statement and
      where it belongs. An `n/a` of a repository with a release says that the profile holds
      no reason, because a wrong `false` would hide a duty.
- **Owner decision records** (`--decision-record`, repeatable) are hashed. Their
  digests are the decisions the AGPL baseline row accepts. A record can also take rows
  out. See [Rows that do not apply by decision](#rows-that-do-not-apply-by-decision).
- **The evidence folder** (`--evidence-root`) is searched for sealed SLSA
  verification packets. Release row R02 is `y` only when one of them verifies the
  newest release against the signer workflow that this release called.
    - The newest release is the `v*` tag with the highest version in the audited history.
      Its workflows are read at its commit, so a later repair of a workflow changes
      nothing about it.
    - The release gate and this row read a build workflow of the repository with the
      same code. A local call has to hold every condition of `qualifying-same-repository`
      in [the release gate](#standards-audit-provisional). A call by commit stays `check`, because
      only a reviewed policy entry can show that such a workflow builds what it signs.
    - A packet for the repository's own workflow holds a `gh attestation verify` command
      with `--signer-digest` and `--source-digest` (both the release's commit),
      `--source-ref refs/tags/<tag>` and `--deny-self-hosted-runners`, beside `--repo`,
      `--signer-workflow` and `--bundle`. A packet for the SLSA generator holds a
      `slsa-verifier verify-artifact` command with `--source-uri` and `--source-tag`.
    - Without a tag, or in a shallow clone, no release is known. The row then reads the
      audited commit and is at most `check`.
- **An allowed-signers file** (`--allowed-signers`) is the SSH allowed-signers list
  against which the signed-head row F20 reads the audited commit's signature. The
  result then depends only on the file, whose digest is recorded. Without it the row is
  a `gap`, because Git would read a list that the repository or the host names.

Most rows are read from committed text, so a `y` means that the repository names the
practice where it configures or runs it. It does not prove that the last run passed.

- Remarks (`#` to the end of the line) and Markdown pages under `.github/` are no
  evidence in the configuration files and workflows. A licence header, a step that is
  commented out and a pull request form satisfy no row. In INI files, a line that
  starts with `;` is a remark too. In TOML files, a `#` inside a string is text and
  stays, and a string that nothing closes shows nothing.
- Texts and docstrings of the scripts in `tools/` and `scripts/` still count.
- A sentence about a change is no evidence: the searches over the whole tree leave out
  `CHANGELOG.md` and the fragments in `changelog.d/`.
- C05 is met when a hosted job changes the source on purpose and ends when no test notices.
  That is `cargo mutants`; `mutmut run` or `cosmic-ray exec` with a look at what survived, because
  both end with success whatever survives; or a script in `tools/` or `scripts/` with `mutation`
  or `mutant` in its name, whose files name sources of that language. A tool that no hosted job
  starts is a `check`. The audit does not judge how many changes may survive.
- C20 is met by a configuration that resolves to the lowest versions. It is also met by a lock
  whose first lines name `--resolution lowest-direct` or `lowest`, when a hosted job installs it.
- C24 and C25 are also met by a Python script in `tools/` or `scripts/` that starts the program
  as a module, such as `[sys.executable, "-m", "vulture", "src"]`.
- C30 reads the workflows and the scripts that a hosted job starts.
- C49 is met only when first-party source names CODATA 2022, in code or in a remark beside
  it. Pages, tests, vendored files and lists such as `conformance/release-claims.json`
  name the standard without using its values.

R17, the scan of container images, is `n/a` when `.clusterfuzzlite/Dockerfile` is the only
Dockerfile and no workflow pushes an image. ClusterFuzzLite builds that image for one CI
job and nobody receives it (ruling of 2026-12-22). The audit does not check that its base
image is pinned by digest.

The result is printed, or written to a new file with `--out`. Without `--baseline` the
command exits 0 once the audit is complete, whatever the cells say.

### Languages that a row leaves out

The marker of a core row knows the tools of a few languages: Python for most rows, Rust for C02,
C05 and C08, and [TypeScript and JavaScript](#typescript-and-javascript) for twelve of them. In a
repository with source in further languages, a met row therefore proves its practice only for a
part of the source. The result names the rest:

```json
{
  "cells": {"C07": "y", "C18": "gap"},
  "unjudged_languages": {"C07": ["rust"], "C18": ["rust"]},
  "met_with_unjudged_language": 1
}
```

- `unjudged_languages` gives for each such row the languages of the first-party source for
  which it has no answer. A language is named when the marker does not know it. It is also
  named when the row is met by another language's tool and nothing was found for this one.
- `met_with_unjudged_language` is the number of `y` rows among them. Read `summary_counts`
  only together with it.
- C01, C46 and C47 are about the Python package and are asked of no other language. Shell
  is named only when it is the only language. A row that is `n/a` or `pending` names nothing.
- `out_of_scope_languages` gives for a row the languages of which its practice is not asked,
  each with the reason, such as `{"C21": {"lean": "a build has no order of tests"}}`. Lean
  proofs beside a program in another language are named there, and for C08 the code whose
  interface nobody outside the repository can use.

C08 asks for a check of each public interface that others can install:

| What the repository has | What C08 asks |
| --- | --- |
| A Python package: a `[project]` or `[build-system]` table, `setup.py`, or `[metadata]` in `setup.cfg` | griffe |
| A crate with a library that Cargo may publish | `cargo semver-checks` |
| Python that no package holds, such as tools and tests | Nothing |
| A crate with `publish = false`, or without a library | Nothing; `cargo semver-checks` passes over it too |
| A `package.json` with a name and a version that is not private | API Extractor, publint or Are The Types Wrong |
| A private package, and an extension of VS Code | Nothing |

When none of these packages is there, C08 is `check` while the repository could
still [hold a package](#where-there-is-no-package), and `n/a` otherwise.

#### TypeScript and JavaScript

A tool counts only when a hosted job starts it. The reader follows the scripts of a `package.json`
that the job calls through npm, pnpm, Yarn or Bun, and the scripts that Node runs from a folder
such as `scripts` or `tools`. A dependency or a settings file alone proves nothing.

| Row | What meets it |
| --- | --- |
| C02 | Tests that use fast-check |
| C05 | `stryker run` |
| C08 | See the table above. API Extractor counts without `--local`, which writes the report anew |
| C18 | dependency-cruiser, or a rule of eslint-plugin-boundaries as an error |
| C19 | Knip or depcheck |
| C21 | Vitest with `sequence.shuffle`, Jest with `randomize`, or `node --test --test-randomize` |
| C22 | The ESLint rule `complexity` as an error, or `noExcessiveCognitiveComplexity` of Biome |
| C23 | `jsdoc/require-jsdoc` as an error, or TypeDoc with `notDocumented` and warnings as errors |
| C24 | Knip or ts-prune |
| C29 | ESLint with `--max-warnings 0`, or Biome with `--error-on-warnings` |
| C32 | Tests with model runs of fast-check |
| C34 | Tests with snapshots |

C07, C20 and C31 have no usual tool for these languages. They leave them out, and the result says
so under `row_notes`. The reader searches the settings and does not run them, so a rule that only a
shared configuration switches on is not seen.

What a row asks of Lean proofs:

| Rows | Answer |
| --- | --- |
| C11 | `y` when a hosted job builds the proofs, a warning ends the build, the axioms are compared with those of Lean, and no source holds an open proof or an axiom of its own. Lean only warns about `sorry`, and says nothing about an `axiom` that somebody wrote. So a part of this alone is `check`. Without a build in a hosted job the row is `gap` |
| C02, C32 | Not asked while C11 is `y`: a theorem speaks about every input |
| C07 | `example`, `#guard` or `#guard_msgs` in a source, and a warning that ends the build |
| C23 | The linter `linter.missingDocs`, and a warning that ends the build |
| C24, C29 | A warning that ends the build |
| C05 | Not asked while C11 is `y` and the theorems speak only about what Lean itself defines: a changed proof that compiles proves the same. With a definition of the repository the row is met when a hosted job starts a tool under `tools/` or `scripts/` with `mutant` or `mutation` in its name that changes the Lean sources. Without one there is no answer, because nobody knows whether a theorem would notice a change. That a theorem is true and says nothing is found only by such a run |
| C08, C18 to C22, C31, C34 | Not asked; the result has the reason |

A warning ends the build with `lake build --wfail` (or `--fail-level=warning`), with
`warningAsError` in the lakefile, or when `lean -DwarningAsError=true` reads every source.
`lean --error=warning` refuses nothing: the option takes the name of a kind of message, and
no kind has this name.

The axioms are compared in one of three ways:

- `#guard_msgs in #print axioms NAME` expects only `propext`, `Quot.sound` and
  `Classical.choice`, or no axiom at all. Every such guard has to, and none may drop the message.
- A Lean program uses `collectAxioms` and names those three.
- A source prints the axioms, and a step or a script of the job that builds the proofs names
  those three, or says that a proof may not depend on any axiom.

The audit reads each job by itself: its steps, the local actions, the Make targets that it
calls, the tasks of `pixi.toml` that it starts with `pixi run`, the scripts of a `package.json`, and
the scripts of the repository that any of them starts. A target or a task that a script calls and a
script that a Python script imports belong to them. A script is named by its path in the
repository, or by a name in the folder of its step. A command that only reads a script, such as
`mypy tools/gate.py`, starts nothing. A step or a job with
`continue-on-error: true`, and a command with `|| true`, count for nothing. The same holds for a
line of a recipe with `-` in front. C08 and C23 read the jobs in the same way. The audit does not
run Lean, and it does not see which theorems a list leaves out.

The status of a row does not change. In a repository with a `[project]` table, code in
another language takes no met row away. In a repository without the table, a row is `check`
when its marker does not know one of the languages, and the list says which one.

SARIF has both fields in the properties of the run, and each finding names the languages of
its row. The comparison with an earlier result says it in words:

```text
this run: 62 met, 5 of them with an unjudged language
rows that say nothing about rust: C07 (y), C18 (gap)
```

### Rows that do not apply by decision

An owner decision can take rows out for one repository. Its record has a line in this
form, with or without a list mark before it:

```text
Tier 0 rows that do not apply to owner/name: F12, F15
```

An open row becomes `n/a` when these three agree:

1. The caller names the record with `--decision-record`.
2. The record is an approved decision of the owner and has such a line for the repository.
3. The committed `GOVERNANCE.md` cites the record as `Decision record: sha256:` with the
   record's digest. Words may stand before the colon, such as `Decision record for the
   first two:`. The reason belongs beside it.

A record that takes rows out begins with a header that holds these three fields, each
once. Other fields may stand beside them, and a name may follow the owner in round
brackets:

```yaml
---
record_type: decision
decided_by: owner
status: approved
---
```

A note, a proposal or a decision of somebody else ends the command with status 2. The
command reads what the header says and cannot prove it, so name only records that you
trust.

The result lists these rows under `not_applicable_by_decision` with the digest of the
record. A row that is met stays `y`, and a row whose stage has not started stays
`pending`. The badge row P06 does not ask for the documentation badge while F12 is out
and there is no documentation site.

A line that starts in this way and goes on in another form ends the command with status
2, and so does a row that the profile does not have. The name of the repository is
compared with the name in the audit without regard to letter case. The owner is compared
only when `--name` gives it, because a local checkout does not prove its name on GitHub.

### Comparing with an earlier result

`--baseline FILE` compares the run with an earlier result of the same repository. The
command prints the comparison on standard error and exits 1 in three cases:

- **Lost:** a row that was `y` is now `gap`, `check`, `owner` or `target`.
- **Not measured:** a row that was `y` is now `pending`, for example because a shallow
  clone has no release tags.
- **More open rows:** the number of `gap`, `check` and `owner` rows rose. The number is
  taken over the rows that both runs measured.

The comparison names every other changed row too, and none of these changes fails by
itself. A row that becomes `n/a` needs a written reason. The output names the decision
record where one took the row out.
When a stage starts between the two runs, its rows were `pending` before. They are open
now and not lost, and the output says which stage started.

The file is a result that this command wrote, of the schema `rigor.tier0.v1`,
`rigor.tier0.v2`, `rigor.tier0.v3` or `rigor.tier0.v4`. The command exits 2 and writes no result in these
cases:

- The file is of another repository, kind or profile. The name comes from the directory
  unless `--name` sets it.
- The earlier run had a settings snapshot and this one has none. The missing settings
  would read as lost rows.
- The earlier run had the repository profile and this one has none. P13 would be asked
  for again.

A different `rules_sha256` does not stop the comparison. The output then says that a
changed rule can be the reason for a changed row. To tell the two apart, audit the
baseline's commit again with the present version. A `rigor.tier0.v1` file does not name
its rules, so the output always says it there.

### Versions of the result

A later version adds members to the result and removes none.

| Schema | New members |
| --- | --- |
| `rigor.tier0.v1` | The identity of the audited commit, `cells`, `summary_counts`, `evidence_digests` |
| `rigor.tier0.v2` | `rules_sha256`, `core_stage`, `not_applicable_by_decision` |
| `rigor.tier0.v3` | `unjudged_languages`, `met_with_unjudged_language`, `row_notes`, `kind_stated` |
| `rigor.tier0.v4` | `out_of_scope_languages`, `unrelated_release_tags` |

A program that reads results can test itself against
[one example of each version](https://github.com/anulum/rigor-foundry/tree/main/tests/fixtures/tier0-result).
The four files are audits of the same commit, each by the program that wrote its version. It
should refuse a schema that it does not know.

### Capturing the facts of a commit

```bash
python -m tools.capture_release_facts \
  --repository owner/name --revision FULL_COMMIT_ID --pypi-project name \
  --output NEW_DIRECTORY
```

This program is part of the repository and not of the package, because the package opens
no network connection. It reads from `api.github.com` and `pypi.org`, changes nothing
there and writes two files:

- `snapshot.json` (`rigor.tier0.snapshot.v3`) has the repository's settings and whether
  PyPI has a release of the project. `tag_verified` is `true` when GitHub verified the
  signature of every `v*` tag of the commit, `false` when it did not, and empty for a
  commit without such a tag. `release_files` names the files of the newest release, which is no
  draft and no preview. It is empty when that release has no files or there is none.
- `ci-jobs.json` (`rigor.github.jobs.v1`) has every workflow run of the commit with its
  workflow file, event and attempt, and the last result and address of each job.

The program takes a token from the environment variable `GITHUB_TOKEN`. It has to belong
to an account that administers the repository, because GitHub hides settings from others.
An answer that is refused or has another form ends the program with status 2 and no file.
It is never read as a setting that is switched off.

Leave `--pypi-project` out for a repository without a package. A foreign project on PyPI can have
the name of the repository.

### When the core rows start

The C rows leave `pending` when `pyproject.toml` has a `[project]` table, or when the
commit holds first-party source. That is a file in C or C++, Go, JavaScript, Julia,
Lean, Mojo, Python, Rust, shell, SystemVerilog, TypeScript or Verilog, repository tools
and scripts included. The shell and Python steps of a composite action count too, because
its `action.yml` is where such a product keeps its program. The audit ends with status 2
when an `action.yml` is too large or too deep to be read. These files do not count:

- **By place:** anything below `.github/`, `docs/` or `doc/`, in a test directory, or in
  a directory for vendored code such as `vendor` or `node_modules`, and symbolic links.
  `external` counts as such a directory at the top of the repository only.
- **By name:** test files such as `rank_test.go`, and generated files such as
  `rank_pb2.py`, `rank.pb.go` and `rank.min.js`.
- **By text:** a file that says `@generated` or `DO NOT EDIT` in a comment before its
  first statement, and a bare package marker such as an `__init__.py` with only a
  docstring. The text of a file above 8 MiB is not read, so such a file counts.

In a repository without a `[project]` table, a row answers only for languages that its
marker knows:

| Rows | Marker knows | Otherwise |
| --- | --- | --- |
| C15, C25, C27, C33 | practices of Python itself | `n/a` without Python code |
| C07, C20, C31 | Python | `check` when there is another language |
| C18, C19, C21 to C24, C29, C32, C34 | Python, TypeScript and JavaScript, each with its own tool | `check` when there is another language |
| C02, C05, C08 | The same and Rust | `check` when there is another language |

Shell counts here only when it is the only language, so a helper script does not turn
the rows of a Python repository into `check`.

#### Where there is no package

C01, C46 and C47 are about a Python package, whatever other languages the repository has, and C08
is about any interface that others can install. A repository that only holds tools, tests,
documents or proofs has no package, and the four rows are `n/a`. The result gives the reason
under `row_notes`. A package that is added later changes the answer by itself.

They are `check` while there could be a package that the root does not declare:

- Python code lies in `src/`, or beside an `__init__.py` outside `tools/`, `scripts/` and tests;
- a manifest in any folder states a package, such as a `pyproject.toml` with `[project]`, a
  `go.mod`, a `package.json` without `"private": true` or a `Project.toml` of Julia with `name`
  and `uuid`;
- Cargo may publish one of the crates.

Manifests of tests, of vendored code and below `.github/` do not count. Without a
`pyproject.toml`, a package of another language leaves C01, C46 and C47 at `n/a`.

**Known limit.** A repository with a `[project]` table keeps the answers it always had.
Its code in other languages is not judged by these rows. The result names
[the languages that a row leaves out](#languages-that-a-row-leaves-out).

`--sarif-out` writes the result as SARIF 2.1.0 as well. A `gap` becomes an error,
a `check` a warning and an `owner` row a note; other statuses are not findings.
Each profile row is a rule `tier0/<row>`.

- **Profile text.** The profile is licensed separately, so by default a rule
  carries only the row id, a generic title and a link to this page.
  `--sarif-profile-text` copies the row's practice and marker text into the rules
  and names beside them the licence that the profile's REUSE `.license` file
  declares. Without that file the option is refused.
- **Anchors.** When the audited revision commits the exact profile given, each
  finding points at its row's line in that file. Its
  `primaryLocationLineHash` comes from the rule and the path only, so an alert
  keeps its identity across commits.
- **Code scanning.** `--code-scanning-sarif-out` writes only the anchored
  findings, because code scanning needs a location. Findings without an anchor
  stay in the `--sarif-out` artefact.

## Standards audit (provisional)

```bash
rigor standards-audit --profile enterprise_repository_tier0_profile.json \
  --repository path/to/repository --snapshot mirror-snapshot.json \
  --registry standards.json \
  --pack uwg-now-core.json --pack uwg-adopt-engineering.json \
  --pack uwg-domain-regulatory.json --pack uwg-watch-horizon.json \
  --pack uwg-practices.json \
  --repository-profile repository-profile.json --trust-store packs-trust.json \
  --standards-profile-path standards/profile.json \
  --practice-mapping openssf-mapping.json --out standards.json.result
```

The provisional `standards-audit` command audits one repository commit against
the StandardPacks that ORDINANTIA compiles from its standards registry. It emits a
`rigor.standards.v1` result for the commit and names every input by its digest.
It computes the commit's `rigor.tier0.v4` result in the same run, with the same
inputs as `tier0-audit` (`--profile`, `--repository`, `--revision`, `--snapshot`,
`--decision-record`, `--evidence-root`, `--allowed-signers`, `--repository-profile` and
the Git trust options), and embeds it, so the cells it relies on are its own.

- **The registry** is read from `--registry` and refused unless its SHA-256 is the
  pinned digest. `--registry-sha256` names another, which is admitted only in a dry
  run, so a substituted registry cannot shrink a production audit. RIGOR
  recomputes from the registry what each pack must contain: the source digest and
  the exact controls.
- **Each pack** (`--pack`, repeatable) is admitted only if it parses, matches the
  recomputed source digest and controls exactly, and carries the baseline licence
  or a licence that names an owner decision whose record is supplied
  (`--owner-decision`, repeatable). Its signature must verify against the keys of
  `--trust-store`; without that file every pack is refused. A refused pack is
  listed with every reason.
- **Applicability** comes from the standard's class and scope domain in the
  registry, the control's condition, and the repository profile
  (`--repository-profile`, schema `rigor.standards.repository-profile.v1` or `v2`: scope
  domains, whether the repository is deployable and sellable, whether watched
  standards are included, and its domain). A fact the decision needs and the
  profile does not give makes the control's applicability `unknown`, never
  "does not apply". `scope_domains` may name only the scope domains that the entries of
  the registry have, each once: with a misspelt name the rules of that domain would
  otherwise be left out without a word. `domain` is another fact, which a condition reads,
  and may have any name.
- **Kind of the repository.** A `v2` profile may also state a `kind`, and a condition on
  `repo.kind` reads it. The object `repository_kinds` of the registry declares the kinds
  with one definition each: a `website` is delivered for publication, a `tool` supplies
  software for other projects. A profile states one of these names exactly as it stands
  there, and the registry is refused when a condition compares the kind with another name.
  A profile without a kind leaves a rule that asks for it `unknown`, never "does not
  apply". A `v1` profile states no kind. The option `--kind` is something else: the place
  of the repository in the audit, `flagship`, `member` or `profile`.
- **Coverage.** Every control of the registry appears in the result, whether or
  not its pack was supplied, so a missing pack cannot shrink the audit.
- **Engineering practices.** The registry also lists engineering practices, each
  with the `tier0-audit` rows that prove it. They stand in the result's `practices`
  block and not in `controls`. A repository cannot claim a practice, so a standards
  profile that names one is refused, and no practice blocks publication for want of a
  claim.
    - `checker_rows` gives each row's status as the same audit found it, or
      `null` for a row that the result lacks. `unjudged_languages` names the languages of
      the source that a row leaves out, and the reason of a met practice repeats them.
    - The reason is `practice-rows-met` when every row is `y`, `practice-rows-open`
      with the rows that are not, or `practice-without-rows`. A practice without rows
      needs a signed assessment.
    - The status is always `check`, because no control can pass yet.

- **Claims.** The standards the repository claims come from a standards profile:
  `--standards-profile-path` reads it from the audited commit, which binds the
  claims to it; `--standards-profile` reads a file, whose claims stay unbound.
  For each promoted claim (`implements`, `conformance-tested`, `certified`) RIGOR
  checks the evidence: the Tier 0 rows the standard needs must be cited and be `y`
  in its own Tier 0 result; each named artefact must be a regular file at the
  commit with the stated SHA-256, read as raw bytes; the evidence digest must be
  that artefact's, or the RFC 8785 digest of `{"artifacts": [...]}` in the given
  order; one evidence digest may not serve two claims without distinct artefacts.
  A framework standard needs a practice mapping (`--practice-mapping`, schema
  `rigor.practice-mapping.v1`, provisional) for the same standard and repository,
  and OpenSSF a valid badge level.
- **The evidence map.** Which Tier 0 rows each standard's checker evidence must
  cite, which standards are frameworks needing a practice mapping, and which badge
  levels a standard admits come from an evidence map maintained outside RIGOR
  (`--evidence-map`, schema `rigor.standards-evidence-map.v1`), refused unless its
  SHA-256 is the pinned one; `--evidence-map-sha256` names another, admitted only in
  a dry run. Without a map those checks stay open.
- **Routes.** A claim whose evidence is a digest without artefacts stays open
  whatever rows it also cites. Artefacts on the checker route are checked at the
  commit, but RIGOR does not yet tie a row's evidence files to the standard, so the
  claim stays open on that association.
- **Gap or check.** A bound claim that RIGOR can show to be false is `gap`, and so
  is the verdict. Evidence it cannot verify yet stays `check`: a tool report or
  test digest without a resolver, a CI link, a mapping or badge without
  authentication, a cited row that is not `y`, or an unbound profile, which every
  claim of an unbound profile says. Every reason carries a code.
- **Evidence contracts.** A signed assessment of a control
  (`--control-assessment`, repeatable, schema
  `rigor.standards.control-assessment.v1`) is held to the control's evidence
  contract, and a promoted claim without one stays open. The assessment names its
  subject (repository, full commit, control and the digests of the control and of
  its contract), the assessor, `assessed_at`, the decision, its evidence
  references and reviewer attestations; reviewers sign everything else, with the
  subject the audit expects, so an approval cannot move to another commit. Steps,
  in order, stopping at the first that fails: the subject is the audited one; the
  decision is `pass` or `fail`; it takes effect no earlier than the commit; the
  reviewer roster (`--reviewer-roster`, `rigor.standards.reviewer-roster.v1`), the
  review trust policy (`--review-trust-policy`, an offline trust policy with key
  lifecycles) and the adapter locks (`--adapter-locks`,
  `rigor.standards.adapter-locks.v1`) are supplied; every evidence item binds a
  locked adapter; the evidence is fresh and covers every required adapter and type
  at `assessed_at`; enough independent reviewers signed; evidence, reviews and keys
  are still valid at the audit's own clock, read once when the command starts and
  recorded as `audited_at`; every evidence item is a regular file of the commit
  with its digest and size; and the roster, trust policy and locks are each pinned.
  `assessed_at` is the effective-from instant the reviewers signed, not an
  authenticated time.
- **Independent reviewers.** A review counts when it was signed after the latest
  observation it endorses and no later than `assessed_at`, holds both at
  `assessed_at` and at `audited_at` (verified, unexpired, its key active then and
  when it was signed), with a key the roster gives the reviewer's person, and that
  person did not make the commit: neither the assessor, the author or committer,
  anyone named by a `Seat:`, `Co-authored-by:`, `Signed-off-by:` or
  `Authored by <names> (<email>)` line, nor any signer of the commit, found by the
  SSH key in its signature. The names a commit records are its author's own
  assertion, so an unsigned commit, or a signer the roster cannot name, leaves no
  reviewer independent. One review counts per person, whatever aliases they use,
  chosen only among reviews valid at both instants; the result records the
  reviewers at `assessed_at` and those counted at both. A verified,
  current and committed `fail` makes a promoted claim false, and a `gap` when the
  claims are bound; a contract that holds stays `check`.
- **Publication.** The result's `publication` block says whether the standards may
  be published, and every coded reason they may not. RIGOR computes it and reads no
  claim of it: the practice rows (exactly F01–F38 except F33, P01–P14, C01–C50,
  R01–R25, T01–T07) come from its own Tier 0 result and must each be `y` or `n/a`
  (a T row may also be `target`; `owner` is an unsettled owner cell, `gap`, `check` and
  `pending` are incomplete). Every applicable standard needs a status. `aligned` and `planned` are
  honest answers and block nothing once the owner has signed that the standard applies;
  until then they are counted as pending sign-off. Unknown applicability and a
  contradicted claim block. `targets` names the T rows, which block nothing: `open` ones
  are not reached, and under `not_applicable_yet` stand T04 before the first release and
  T07 while the repository is not deployable and sellable. Decisions only the owner can
  make come from a publication decision (`--publication-decision`,
  `rigor.standards.publication-decision.v1`) for the exact repository, commit, Tier
  0 profile, repository profile (`repository_profile_digest`, the RFC 8785 digest of
  the profile's facts as RIGOR parsed them, whatever digest a caller reports),
  applicable standards and practice rows: applicability sign-off, each `n/a` row by
  name, the regulatory determination of a deployable and sellable repository (its
  text and the text's SHA-256) and inventories of owner decisions and triage that
  must cover every owner row, blocking row and contradiction. Covered but open items
  still block, and every open item blocks on its own. The decision is current only
  when pinned; it has no pinned digest yet, so `--publication-decision-sha256` is
  admitted only in a dry run, and a decision made after the audit's instant refuses
  the audit.
- **Header years.** The result's `headers` block holds the copyright years of the
  commit's headers to the pinned Tier 0 profile's `spdx_header_year_policy`, against
  a base. No tag selects the base: only a release-base record (`--release-base`,
  `rigor.standards.release-base.v1`: repository, release, the commit it peels to and
  the tip it was selected for) or a pull-request base record (`--pr-base`,
  `rigor.standards.pr-base.v1`: repository, number, exact head and base). One of
  them at most; it must name this repository and commit, and its base must be a
  commit object (an annotated tag's own id is refused), held, and a strict ancestor,
  read from the commit objects alone (local grafts make it unverifiable, and the
  commit-graph cache is not used). Changed files are those added, modified or
  changed in type since the base, with renames off, so a moved or copied file is an
  added one. The year is the UTC year of `audited_at`. Every committed file is read
  as text, whatever attributes say. Within its first 20 lines a header carries `©
  Concepts 1996–<year>` and `© Code 2020–<year>` (a `.license` sidecar may carry
  `SPDX-FileCopyrightText: 1996-<year> … (concepts)` and `2020-<year> … (code)`)
  with one end year; a changed file and the sidecar of a changed file need the
  current year, any other file 2026 or later. A single year, another start year,
  mixed or future years, half a pair and a stale year are each a coded finding; a
  changed file without header lines is listed in `without_header`, for the
  repository's own header policy. Only the years are read; the holder, the dash and
  the rest of the line are the header form's concern. Without an admitted base the
  block is unassessed. The records have no pinned digest yet, so
  `--release-base-sha256` and `--pr-base-sha256` are admitted only in a dry run; an
  unpinned record only diagnoses.
- **Release gate.** The result's `release` block reports whether a released
  repository's designated release is verified for SLSA provenance. It never
  completes yet: every step runs and reports, and `complete` stays false with
  `release-positive-path-unproven` until a real release of the qualifying pattern
  has been read through it. The inputs are a release scope record
  (`--release-scope`, `rigor.standards.release-scope.v1`: each repository
  `released`, with its latest applicable release as of the capture, or `unknown`), a
  verification packet (`--release-verification`), an independently captured assets
  record (`--release-assets`), the Sigstore bundles (`--release-bundle`,
  repeatable), a Sigstore trusted root (`--sigstore-root`), the sealed `gh
  attestation verify` record (`--gh-verification-record`) and, for a reusable
  workflow that is called by commit, a reviewed callee policy (`--callee-policy`).
  Releases are named by their Git tag. Each bundle is verified in process under the
  root for the release's repository, source commit and tag, and for a runner that
  GitHub hosts; no `gh` process runs and
  no recorded output is trusted. A recorded command may bind the signer digest, the
  source digest and the source reference too, and end with `--deny-self-hosted-runners`,
  so one record serves this gate and release row R02 of `tier0-audit`. The signed subjects must be exactly the
  distributions, and the assets exactly these and any of the verified bundles, which
  cannot sign themselves; `assets` in the block lists the two kinds apart. The tag object must be the release's annotated tag held by the
  audited repository, and the source commit must be in the audited history. The
  block then reports the authenticated classification: `inline` when the
  certificate's signer is its caller, or the workflows' shape read at the source
  commit. A workflow whose bytes are not valid UTF-8 is never classified, and
  anything unknown is unclassified, with the reason. No record has a pinned digest
  yet, so the `-sha256` pins are admitted only in a dry run. Two shapes qualify:

    - `qualifying-pattern`: a reusable call by full commit, granted and running
      `attest-build-provenance` with exactly `id-token: write`,
      `attestations: write` and `contents: read`. Whether such a callee really
      builds what it attests is established only by a reviewed callee policy entry
      for its exact committed bytes.
    - `qualifying-same-repository`: a call of `./.github/workflows/<file>`, a
      workflow of the released repository itself. It needs no reviewed entry,
      because its text is judged at the source commit. `callee_sha256` names the
      bytes, and `conditions` lists each condition with its problems. One job signs
      and waits for another job. It may write the identity token and the
      attestations and read the contents, and at most also read the actions and
      write the artefact metadata; every other job may only read the contents. The
      signing job runs in Bash on an Ubuntu runner, without a container, a service
      or a matrix. It uses only `step-security/harden-runner`,
      `actions/download-artifact`, `actions/upload-artifact` and the attesting
      action, each pinned by its full commit. Its `run` steps hold only commands
      from a closed list that can neither start another program nor write a file
      before the signature. A script that cannot be read completely is refused
      with its line. Two things are not judged. GitHub also finds a commit of a fork
      under the name of an action, so compare each pin with the releases of that
      action. And a build job can restore a cache that another run has stored.

- **The `surfaces` block.** It reports what an audited commit shows publicly, under
  RIGOR's own committed public-surface policy, whose SHA-256 the block records with
  RIGOR's version:
    - **Visibility** comes from the settings snapshot (`--snapshot`), which is not
      authenticated host evidence. Without it the coverage is unknown.
    - **A public repository** has every tracked file at the commit as a public
      surface, and every file is read, binary or not. Each rule is a POSIX extended
      expression that Git evaluates over the committed bytes. The rules cover agent
      vendor and model names, transcript identifiers, private coordination paths,
      preview markers, internal work identifiers and self-asserted conformance
      badges.
    - **Exceptions** are exact strings scoped to a repository and paths, each with
      its reason and the reading that admitted it.
        - Each match is judged on its own. A literal exception covers a match only
          when an occurrence of its text contains the whole match. An exception
          marked as a namespace prefix, ending in `-`, needs only to hold the
          match's first character.
        - An exception still pending a decision is reported, line by line, and keeps
          the block incomplete.
        - A badge exception must be one whole badge on a verifier's badge route.
        - A finding reports the rule, path and line, never the text. A path that is
          not UTF-8 is read under its exact bytes, reported as their hexadecimal
          (`path_bytes`), and keeps the block incomplete.
    - **A README table row** that lists a `planned` or `aligned` claim is a finding,
      in a GitHub table with or without outer pipes.
    - **Test evidence.** For every promoted claim, on any surface and in a private
      repository too, the block reports whether the claim has test evidence. It has
      it only when its evidence routes raise no reason at all.
    - **Generated outputs.** `--surface-inventory`
      (`rigor.standards.surface-inventory.v1`) lists every expected output with its
      path, kind and SHA-256 for the audited repository and commit.
      `--generation-record` (`rigor.standards.generation-record.v1`, repeatable)
      states how RIGOR's conformance generator produced its six outputs: the source
      revision, the generator's module, version and code digest, and every declared
      input. The 14 metadata keys must all be present, none may be added, and
      annotation lines are kept in numeric order. A record of the addendum generator
      (`rigor.standards.addendum-generation-record.v1`) is given the same way. It
      holds the scanner document and the Git blob id of every committed file the
      generator read, not the files' bytes. Its generator code digest covers the
      generator's whole package-internal import closure.
        - Coverage is exact. Every tracked generated output has one producing record
          and every record output is inventoried. Only a bound record produces: a
          record that names another inventory or fails any binding check is still
          judged and reported, but counts as no producer. An output that is not
          listed is found by its bytes and by its rendered header.
        - The generator's version is descriptive. Replay and binding use its module
          and its code or closure digest, never the version label.
        - Each record is judged three ways:
            - **replayed:** regeneration gives the committed bytes, and rendering the
              README again reproduces it. The outputs of a rehearsal never count;
            - **bound:** it names the supplied inventory, its revision is the source,
              an ancestor, its repository is the audited one, and its README is the
              regular blob it names in the source tree's own object format, with the
              digest its metadata holds. An addendum record binds when its files are
              exactly the ones its document declares, `pylock.toml` included when the
              source revision has one. Each must be the regular blob it names at the
              source revision, and the same blob at the audited commit, except
              `README.md`, which the generator rewrites;
            - **owner:** the audit holds no verified owner of the repository, so every
              record's owner is unverified;
            - **authorised:** no audit input verifies the recorded lock, receipts or
              claims yet, so it is never true.
        - The `-sha256` pins pair one to one with the documents and are admitted only
          in a dry run, because RIGOR pins no inventory or record yet.
        - **An ORDINANTIA receipt.** `--ordinantia-receipt` takes a signed
          `rigor.standards.ordinantia-regeneration.v1` receipt and needs
          `--surface-inventory`. `--ordinantia-receipt-sha256` must be its digest and,
          like the other pins, is admitted only in a dry run.
            - A receipt not in the frozen shape refuses the run. This covers a closed
              object, every member present (nullable ones as an explicit null), I-JSON,
              sorted unique lists and a recomputed generator closure.
            - Its signature is authenticated against the review trust policy and
              reviewer roster given for the control assessments, and against the
              receipt signer roster committed in RIGOR. That roster enrols no signer,
              and without a trust policy the authority is missing.
            - Its payload is held against the audited commit, the source revision (a
              held ancestor), the supplied inventory and the repository's name. The
              capture may not precede the audited commit. The covered outputs must be
              exactly the inventory's `ordinantia-export` entries with their digests
              and their bytes, and each must carry the generation headers of its kind.
              The generator must be an entry of RIGOR's reviewed generator list, which
              is empty, so every generator is unassessed.
            - **Evidence for its inputs.**
                - `--ordinantia-profile` takes ORDINANTIA's repository profile, the
                  document whose RFC 8785 digest is the receipt's profile lock. It must be
                  a strict I-JSON object. Its `repository` must name the audited
                  repository, either by the bare name or by the receipt's `owner/name`,
                  ignoring case, and its `production_k2_release_attested` must be exactly
                  `false`. RIGOR does not interpret its other members, but the digest
                  binds them.
                - `--public-inventory` takes the P12 public repository inventory. It must
                  be the receipt's bytes, the RFC 8785 form of a sorted array of unique
                  bare names, as many as the receipt's count.
                - Their `-sha256` pins are admitted only in a dry run. Neither document
                  may be given without a receipt.
            - **Each input is `verified`, `mismatch` or `unverified`.**
                - The lock is held against the profile. The existing text, README and
                  `REUSE.toml` inputs are held against the regular blobs at the source
                  revision; a null input means the file is absent there. The decision
                  digests must be among the audit's owner decisions.
                - A mismatch is a refusal. Missing evidence leaves an input unverified.
                - The P12 profile locks, the ecosystem aggregate and the standards URL
                  have no independent evidence yet and stay unverified. So no P12 receipt
                  is accepted.
            - **Acceptance.** A receipt is accepted only with no signature problem, no
              refusal, an assessed generator and every input verified. Only then do the
              `ordinantia-export` outputs it lists move from `unassessed` to
              `receipt_covered`.
            - `surfaces.generated.receipt` reports the receipt's digest, whether a pin
              was given, the signature problems, the refusals, the generator's
              assessment, the owner's status, every input's verdict and `accepted`.
            - The receipt signer roster and the reviewed generator list committed in
              RIGOR are empty, so the audit accepts no receipt yet. The receipt is
              diagnostic until a receipt pin, a signer and a generator are committed in
              RIGOR.
    - **RIGOR's own commit.** The block also records RIGOR's commit, when it runs
      from a clean Git checkout.
    - **Never complete yet.** No supplied inventory or record is pinned, and no
      record's authority is verified, so the block is never complete.
- **The `eligibility` block.** It is recomputed after every gate and lists every
  blocker with its gate and code, so no blocker hides another. The blockers are:
    - a dry run;
    - an open row of `tier0-audit`;
    - an incomplete publication, headers, release or surfaces block;
    - an unknown release scope, or a historical assessment;
    - unknown surface coverage;
    - a control whose applicability is unknown, that nobody claims, that is a gap,
      or that has not passed;
    - the absent pack-signing authority.

    The last means it is never eligible yet.

- **The audit's instant.** The command reads the UTC clock once when it starts,
  records it as `audited_at`, and uses it for every time check, the header year
  included.
- **Pins.** Outside a dry run the Tier 0 profile, the registry and the evidence map
  must be the pinned ones; the refusal names every input that is not. The roster,
  review trust policy and adapter locks have no pinned digest yet: supplied without
  one they are evaluated but only diagnose, and `--reviewer-roster-sha256`,
  `--review-trust-policy-digest` and `--adapter-locks-sha256` are admitted only in a
  dry run. The Tier 0 result must name the audited tree's repository, commit and
  kind, and its digest is recorded.

No control passes yet. A verified signature shows integrity, not authority, and
signing StandardPacks needs an explicit pack-signing binding that the delegation
authority has not issued. A control is therefore at most `check`, with the
reasons that apply to it, unless a claim is shown false.

Packs marked as dry runs, by any SemVer prerelease version or a dry-run source
URI, are refused unless `--dry-run` is given. A dry-run result carries
`"dry_run": true` and binds nothing: whatever its verdict, a consumer must refuse
it for production use.

The result is printed, or written to a new file with `--out`. The command exits 0
once the audit is complete.

## Plan admission attestation (provisional)

```bash
rigor plan-admission --changeset changeset.json --findings findings.json \
  --prior-definitions prior-definitions.json \
  --profile-lock-sha256 <active profile lock> --pack <pack id>=<pack sha256> \
  --ed25519-key gate-ed25519.pem --ml-dsa-65-key gate-ml-dsa-65.pem \
  --key-epoch 1 --valid-minutes 30 --out changeset.dsse.json
```

The provisional `plan-admission` command signs the admission of one
`plan_changeset.v1` document. It creates a DSSE envelope over an in-toto
Statement v1 with the `plan_admission_predicate.v1` predicate. The statement binds the change set by
the SHA-256 of its RFC 8785 bytes, taken with `plan_admission_attestation_sha256`
set to `null`. It also names the change set's namespaces sorted, its base
definitions, the active profile lock, each standard pack, the findings digest and
the validity window.

Both halves of the operator's `rigor_gate` key pair sign the same 90-byte message:
the Ed25519 key, then the ML-DSA-65 key with the context `gotm.hybrid-dsse.v1`.
The message is RigorFoundry's domain-separated signing message under
`rigor-foundry.plan-admission.v1`, taken over the SHA-256 of the DSSE
pre-authentication encoding. Each key identifier is the full stem of the pair's
`gotm-key-bundle.v1`, `gotm:key:rigor_gate:e<epoch>:<sha256>`.

The envelope file holds canonical RFC 8785 bytes with no trailing newline. Its
SHA-256 is the value of the change set's `plan_admission_attestation_sha256`.

The command prints:

- the key stem;
- the public key bundle;
- the validity window;
- that digest.

`findings.json` is an array. Each finding is an object with exactly four members:

- `code`: a portable identifier;
- `subject`: the id of an item, or `null`. An id is two to eight capital letters, a hyphen
  and a number;
- `blocking`: `true` or `false`;
- `message`: a text.

`prior-definitions.json` is an object. It names the definition digest of each item in
the graph from before the change, and may hold items that the change set does not touch.

The command signs one kind of change set: each patch replaces one whole item,
`/items/<item id>`, by a value with the same `id`. Drafted items are published in this
way. The command does not read the state of an item, so it also signs the replacement of
an item that was no draft. A verifier that allows only drafts has to check the state.

The command refuses:

- a blocking finding, and a finding of another form;
- a patch that does something else than such a replacement, and a second one for the
  same item;
- an item whose namespace, the part of its id before the hyphen, is not among the
  change set's `namespaces`: its owner would not be asked;
- base definitions that name other items than the patches, or another digest than
  `prior-definitions.json`;
- a key file that grants group or other permissions, is encrypted or holds another
  kind of key;
- a change set whose profile lock differs from `--profile-lock-sha256`;
- a `--key-epoch` outside 1 to 2^53 − 1, the range Core and ORDINANTIA decode;
- an existing output file.

The statement holds the digest of the findings and the base definitions, and not the
graph. A verifier that relies on the state of the graph has to compare it again.

Emission grants nothing. The verifier resolves the signer's key bundle from its own
trust records and checks namespace approvals separately. The keys are never
retained.

## Release documents (provisional)

```bash
rigor release-export --root CHECKOUT --claims conformance/claims.json \
  --audit STANDARDS.json --lock LOCK.json --snapshot snapshot.json --jobs ci-jobs.json \
  --profile PROFILE.json --registry REGISTRY.json \
  --service-key SERVICE.json --repositories repositories.json \
  --receipt RECEIPT.json --definition ITEM.json --output INPUT.json
rigor release-stage --root CHECKOUT --input INPUT.json --output NEW_DIR
rigor release-commit --root CHECKOUT --tag vX.Y.Z
```

Use an audit made with `--dry-run`. The provisional `release-export` command checks
each receipt against its definition and the audited history. Repeat `--receipt` and
`--definition` once per item. The public service key and the repository register come
from the caller. The command permits rehearsals only. Read the count of other
repositories and the list of uncovered commits before staging.

The provisional `release-stage` command writes the six documents from that export into a
new folder. The provisional `release-commit` command then checks that the commit of the
release adds these documents to the audited commit and nothing else. All three open no
connection and end with 2 when they refuse something.
[Staging conformance evidence](addendum-g.md) describes each file and each check.

## Conformance statement signature (provisional)

```bash
rigor conformance-sign --staged staged --repository owner/name --revision <full commit> \
  --ed25519-key gate-ed25519.pem --ml-dsa-65-key gate-ml-dsa-65.pem \
  --key-epoch 1 --out conformance.intoto.dsse.json
```

The provisional `conformance-sign` command signs the `conformance.intoto.json` of the
six files that the [release documents](addendum-g.md) generator stages. It signs the
file as it stands, byte for byte, in a DSSE envelope.

Both halves of the operator's `rigor_gate` key pair sign the same message: the Ed25519
key, then the ML-DSA-65 key with the context `gotm.hybrid-dsse.v1`. The message is
`gotm.hybrid-dsse.v1`, a zero byte, the full stem of the pair's `gotm-key-bundle.v1`,
a zero byte and the DSSE pre-authentication encoding. A verifier that asks for both
signatures refuses an envelope that has lost one, and a plain DSSE verifier refuses
both.

The command prints the key stem, the public key bundle, the digests of the statement
and of the envelope, the repository and the commit.

The command refuses:

- a staged set with a missing file, or a file that the statement does not bind;
- a statement of another repository or commit than the ones named;
- a rehearsal;
- a key file that grants group or other permissions, is encrypted or holds another
  kind of key;
- an existing output file.

A signature grants nothing. The release host checks the certificate of the key, the
revocation list and the time from its own trust records. The keys are never retained.

## Judging an attempt (provisional)

```bash
rigor attempt-judge --bundle bundle.json --hub-trust trust.json \
  --operation-id op-1 --attempt-id <32 hexadecimal digits> \
  --ed25519-key gate-ed25519.pem --ml-dsa-65-key gate-ml-dsa-65.pem \
  --key-epoch 1 --out statement.json
```

The provisional `attempt-judge` command reads the evidence bundle that a coordination
hub signed for one attempt of an operation, judges it and signs the statement. It ends
with 0 for an admission, with 1 for a refusal, which is signed as well, with 3 when the
verified evidence does not hold what a judgement needs, and with 2 for an input that it
cannot read or trust. The keys are opened only after the judgement and never retained.
It needs a hub that records the settlement of an operation: Synapse Channel 0.99.82 or
later. [Judging an attempt](attempt-statements.md) shows how the bundle is made and lists
every reason and the form of the statement.

## Project profile (provisional)

```bash
rigor project-profile-seal --draft profile-draft.json --out project-profile.json
```

A project profile (schema `1.0`) says which packs a project uses, at which target
maturity, and with which own decisions, stricter overlays and waivers. Each of its
records holds the SHA-256 of its other fields, which nobody can write by hand.

The provisional `project-profile-seal` command reads a draft without these digests and
writes the sealed profile:

- the digests of the packs themselves, `source_digest` and `pack_digest`, and the
  `evidence_digest` of a waiver belong in the draft, because they say what was chosen;
- a digest that the draft already holds has to be right. Leave the computed digests
  out of the draft and edit the draft, not the sealed file;
- all eleven requirement categories of the intent and all six lists are required, a
  list may be empty except for `packs`.

It prints the digest of the profile. The command decides nothing and signs nothing.

A whole draft:

```json
{
  "schema_version": "1.0",
  "profile_id": "example",
  "intent": {
    "schema_version": "1.0",
    "risk_class": "production",
    "regulatory_classes": [],
    "target_maturity": "production",
    "requirements": [
      {"category": "accessibility", "requirements": ["WCAG 2.2 AA for the documentation site"]},
      {"category": "compatibility", "requirements": ["Python 3.11 and later"]},
      {"category": "data-classification", "requirements": ["no personal data is stored"]},
      {"category": "deployment-targets", "requirements": ["PyPI and Linux hosts"]},
      {"category": "ownership-and-review", "requirements": ["one maintainer, changes reviewed before a release"]},
      {"category": "packaging-provenance-licence-ip", "requirements": ["wheel with attestation, one licence"]},
      {"category": "prohibited-shortcuts", "requirements": ["no skipped test"]},
      {"category": "quality-and-performance", "requirements": ["every published figure comes from a benchmark"]},
      {"category": "reliability-and-operations", "requirements": ["a failed write leaves the old file"]},
      {"category": "topology", "requirements": ["one command-line program"]},
      {"category": "trust-boundaries", "requirements": ["input files are not trusted"]}
    ]
  },
  "packs": [
    {
      "pack_id": "example-core",
      "version": "1.0.0",
      "source_digest": "1111111111111111111111111111111111111111111111111111111111111111",
      "pack_digest": "2222222222222222222222222222222222222222222222222222222222222222",
      "trusted_key_ids": ["example-pack-key"]
    }
  ],
  "variables": [],
  "assignments": [],
  "applicability": [
    {
      "control_id": "example-core/mobile-release",
      "applicable": false,
      "rationale": "the project has no mobile application"
    }
  ],
  "overlays": [],
  "waivers": [],
  "created_by": "maintainer",
  "created_at": "2026-12-23T12:00:00Z"
}
```

## Profile lock (provisional)

```bash
rigor profile-lock --project-profile project-profile.json \
  --repository-profile repository-profile.json --kind flagship \
  --registry standards.json --pack core.json --pack practices.json \
  --trust-store trust.json --adapter-locks adapters.json \
  --toolchain pylock.toml --out profile-lock.json
```

The provisional `profile-lock` command writes the `EffectiveProfileLock` that the
[release documents](addendum-g.md) need. It reads files alone and opens no connection.

| Argument | File |
| --- | --- |
| project-profile | The sealed project profile, see above |
| repository-profile, registry, pack, trust-store, owner-decision, kind | The same files and kind as for `rigor standards-audit` |
| adapter-locks | The locked tools (`rigor.standards.adapter-locks.v1`), written by `rigor adapter-locks`, see below. Without the file every tool that a control needs is missing, and the lock says so |
| toolchain | The file that pins the project's tools, such as its dependency lock. The lock holds its SHA-256 |

A pack is admitted, and a control applies, by the same rules as in the standards audit.
The lock has schema `1.2` and names the repository, its kind and the digests of the
repository profile and the registry. A CRA policy is not part of it.

| Exit | Meaning |
| --- | --- |
| 0 | The lock is written. The output counts its controls, those that apply and the missing tools |
| 1 | Nothing is written. The output lists each contradiction, such as a fact that the repository profile leaves open or a weakening without a waiver |
| 2 | Nothing is written. A file is malformed, a pack is refused or the output file exists |

`--dry-run` admits dry-run packs and another registry than the pinned one, named by
`--registry-sha256`. The standards audit of such packs is a dry run too, so release
documents from this lock say that they are a rehearsal.

## Statements and locks of the gate tools (provisional)

```bash
rigor adapter-statement --runs runs.json --adapter rigor-gate \
  --revision COMMIT --out rigor.json
rigor adapter-locks --runs runs.json --statement rigor.json \
  --statement ordinantia.json --out adapter-locks.json
```

The provisional `adapter-statement` command says what a gate tool was in one run: its
installed files, rule files, command and environment. The provisional `adapter-locks`
command measures every run again on this host and writes the locks of the statements that
hold. Exit 1 means that a statement is missing or differs; each difference is listed and
no file is written. Neither command starts the tools that it measures.
[Locking the gate tools](adapter-statements.md) defines every digest.

## Check a repository policy

```bash
rigor policy-check --root . --policy config/draft-policy.json
```

The default input is `rigor-foundry-policy.json` under the declared root. The
provisional command accepts a draft as well as a tracked policy. It reads a
single regular file under that root without following symbolic links and
bounds the document to one MiB and 32 levels of nesting.

A valid input prints `policy check: PASS` and returns 0. A defective input
returns 1 and prints each independently diagnosable issue on its own line.
Each line starts with an escaped JSON Pointer, followed by the problem and
a fix hint. For example:

```text
"/native_audits/0/target_paths/1" Invalid repository-relative target. List unique, exact repository-relative targets appropriate to this profile.
```

Pointer indices start at zero. The empty pointer identifies a document-level
failure, such as invalid JSON. The command reports precise member names for
missing or unexpected fields, checks supported policy and adapter variants,
and locates conflicts such as a required CRA state bound to the wrong ignored
path. It omits supplied values from diagnostics. Refused input paths and
unreadable or oversized files return 2.

This is a read-only check. It validates declarations with adapter execution,
policy installation, enforcement and review authority left to their existing
entry points.

## Read-only inspection

`rigor scan --root PATH` inventories one Git repository and emits candidate
evidence. It does not modify the inspected repository.

Git-using commands ignore ambient `PATH` and accept a shared explicit trust
contract: `--git-executable`, repeatable `--git-trust-root`,
`--git-min-version`, and `--git-max-version-exclusive`. An absolute executable
requires an explicit containing root. Reports expose the selected Git version,
executable digest, and trust-policy digest; JSON reports additionally retain
the resolved path, selected root, and provenance identity digest.

JSON report schema 1.4 records `git_object_format`, the declared ignored-path
evidence tuple and digest, a strict discriminated
anchor for every candidate, and `related_anchors`: each candidate's second exact
blob spans, with their roles. `tracked-blob` anchors include path, inclusive
`line_start`/`line_end`, exact scanned `blob_oid`, and `content_sha256`.
`repository-tree` anchors include the path locus, fixed `1:1` state span,
`tree_oid`, and `tracked_content_sha256`. Markdown output renders the same
location, anchor kind, object identity, and digest beside the bounded evidence
excerpt.

Ignored evidence is collected only for exact paths declared by policy schema
1.2. JSON never includes ignored file content, link targets, environment
values, or recursive directory members. `missing` and `unavailable` remain
evidence states and do not create findings by themselves.

### Exact historical revision

Use `rigor scan-revision --root PATH FULL_COMMIT_ID` to inspect an exact
local commit, including SHA-256 Git repositories. The argument must be the
full SHA-1 or SHA-256 commit object ID. The scanner reads the local Git object
store from a temporary checkout outside the source repository. It verifies the
tracked bytes against Git and removes the checkout before writing the report.
The report gives the source repository path, the selected commit and tree, and
the detached state. Current worktree changes, Git tags and branch movement do
not substitute for the selected object.

The historical tree supplies its own tracked policy. Declarations of ignored
paths are validated against that tree's Git ignore rules. Their observations
are unavailable with reason `historical-state-unavailable`, since Git does not
record their contents. The JSON, Markdown and candidate gate options apply to
the historical report. The provisional command has its own CLI contract. The
stable `scan --changed-since` entry keeps its original options.

### Incremental changed-file view

`rigor scan --changed-since REF` restricts the reported and gated candidates to
files changed between the Git revision `REF` and `HEAD`. The full deterministic
report is still computed (`--json-out`/`--markdown-out` write the complete
report); `--changed-since` prints a summary — the number of candidates in changed
files, the total, the changed-file count, and the full report digest — followed by
those candidates, and makes `--fail-on-candidates` gate only on the changed set.
This lets a pull-request or pre-commit check fail only when the changed code
introduces a candidate, without hiding the full-tree report. `REF` is validated
as a plain Git revision (a leading dash can never reach Git as a flag), and the
diff runs through the same trusted, provenance-bound Git executable as the scan.

## SARIF export

`rigor sarif --report REPORT [--review REVIEWS] [--output RESULTS.sarif]
[--profile github-code-scanning]` verifies the report and optional review ledger
before emitting deterministic SARIF 2.1.0. Without `--output`, JSON is written to
stdout. An explicit output parent must already exist. The default export is
read-only and includes every candidate. `--profile github-code-scanning` emits
only reviewed `valid` results, declares what it omitted, and refuses GitHub's
upload limits before writing anything; see [SARIF export](sarif.md) for the state
mapping, the anchor contract and the profile.

## Third-party SARIF import (provisional)

`rigor import-sarif --sarif FILE --producer {architectura,codeql,semgrep,trivy}
--root CHECKOUT --output REPORT.json [--head OID] [--checkout-root PATH] [--require-all-anchored]`
imports one declared producer's SARIF 2.1.0 file into a separate import report.
The file is refused as a whole if it exceeds a whole-file limit, comes from an
undeclared producer or from RigorFoundry itself, or describes another commit.
`--head` is required when any run states no `revisionId`. Each result becomes
an `unreviewed` candidate anchored to a clean tracked blob of the checkout, an
observation, or a skip with its reason. `--require-all-anchored` exits 1 after
writing the report when any result was skipped or any finding stayed
unanchored for lack of a physical location. The audit report, the rule
registry and the SARIF export never change; see
[Third-party SARIF import](sarif.md#third-party-sarif-import).

`rigor import-sarif --execute semgrep-local-sarif-import-v1 --configuration FILE
--target PATH [--target PATH ...] --root CHECKOUT --head OID --output REPORT.json
--binding-output BINDING.json [--timeout-seconds N] [--require-all-anchored]` runs
the import-only Semgrep profile on the checkout's tracked content and imports its
SARIF as `executed`. It cannot be combined with `--sarif`, `--producer` or
`--checkout-root`. `--head` must be the checkout's HEAD, and `--configuration` must
be a clean tracked regular file. `--timeout-seconds` is a positive number of
seconds, 300 by default, and is refused without `--execute`. The run must scan exactly the tracked content
the command loaded, so a checkout that changes in between is refused. The report
and its binding record are two different new files, written only after the
binding succeeds; nothing is written when the run, the import or the binding is
refused. The binding is written first, so an executed report never exists
without its binding. `rigor verify-import --report REPORT.json
--binding BINDING.json` checks both records and that they belong together.

## Lockfile integrity (provisional)

`rigor lockfile-integrity --root PATH [--json]` classifies every entry of every
tracked lockfile by how its content is pinned, and prints a summary with one
line per finding of a recorded entry. `--json` prints the full
`rigor.lockfile-integrity-report.v1` record instead. npm, Yarn 1, Yarn 2+,
pnpm, Cargo, Go (`go.sum` and a workspace's `go.work.sum`), Poetry, Pipenv and
PEP 751 `pylock.toml` lockfiles are classified, a Poetry or
Pipenv lockfile's manifest hash is compared with its tracked manifest, and a
Cargo lockfile's sourceless entries are matched to its tracked manifests.
The command shares the scan's Git provenance options. Findings and refusals
are observations, so it exits 0 whenever it produced a report, and 2 when the
root is not a readable Git repository. The same findings appear as `SC`
candidates in `rigor scan`; see [Lockfile integrity rules](lockfile-integrity-rules.md).

## Content-addressed report differences

`rigor report-diff --before BEFORE.json --after AFTER.json [--output DIFF.json]`
loads and verifies both historical reports, partitions exact candidate
identities into retained, appeared, resolved, and anchor-changed classes, and
binds the result to both report digests. Schema 1.1 also records related-anchor
changes for retained candidates when both inputs use audit report 1.4. Missing
history fails with status 2.

Repository, branch, policy, rule-pack, or scanner changes require the matching
`--declare-*-change` flag and one `--justification`. Superfluous declarations
also fail. Ambiguous relocation can be represented only through a strict
`--anchor-matches` JSON document with exact before/after candidate IDs and a
retained rationale. See [Content-addressed report differences](report-diff.md)
for the schema, replay contract, and non-verdict boundary.

## OSCAL export (candidate evidence only)

`rigor oscal --lock LOCK.json --assessments ASSESSMENTS.json --template TEMPLATE_ID
--generated-at TIMESTAMP [--review-trust-store STORE.json]...
[--output RESULTS.oscal.json]` loads a serialised
effective-profile lock and a JSON array of per-control assessments, maps them
through a built-in evidence-map template, and emits deterministic OSCAL 1.1.3
assessment-results JSON. The export is triage-only: it is **not** a certification
or attestation, omits findings and risks, requires an explicit UTC
`--generated-at` (no wall clock), and points `import-ap` at the documented
export boundary. Built-in template ids are listed in
[Compliance evidence maps](compliance-maps.md). Without `--output`, JSON is
written to stdout; an explicit output parent must already exist and the path
must be created exclusively.

An assessment with reviews, so every `pass` and every `accepted-risk`, names the trust store
whose keys its reviewers used. Give the file of each such store with `--review-trust-store`;
the signatures are verified again before the export, and an assessment whose store is missing
is refused. Take the file from whoever keeps the keys, not from the sender of the assessment:
the check shows that keys of this store signed, not that the store is the right one. What the
count of reviewers can and cannot tell is described in
[Compliance evidence maps](compliance-maps.md).

## Evidence review

`review-template` creates explicit review records. `validate-review` verifies
that those records match the exact report. `gate` and `promote` reject stale or
mismatched state.

When policy declares native adapters, `gate` requires the explicit
`--allow-native-audits` consent flag. Adapters run in the read-only sandbox and
the resulting gate artifact binds HEAD, tree, tracked content, policy, report,
executable, command, environment, sandbox, and output digests. Raw argv and
output are not retained. The structured sandbox evidence records the complete
Bubblewrap compatibility policy, semantic version, binary digest, Debian
package version/architecture/status, package-query binary digest, supported
option-surface digest, and derived provenance identity.
Built-in profiles use the same consent flag and emit structured fail-closed
evidence; see [Built-in adapter profiles](adapter-profiles.md).

A command cannot write to the repository there. pytest warns when it cannot store its
cache, and a project that turns warnings into errors fails for that reason alone. Give such
a command the option `-p no:cacheprovider`.

`timeout_seconds` ends a command that hangs, and a command that is ended has failed. A busy
machine can need many times the seconds that the command needs alone, so set the limit far
above them. This repository's own policy gives each control 3600.

## Rule maturity

`rigor maturity-evaluate --cases CASES.json [--output MATURITY.json]` reads an
explicit schema-1.0 case manifest. Each case names one integrity-verified report
file, one review document, an exact candidate identifier, a portable repository
identifier, measured reviewer-effort seconds, and one or more retained
effort-evidence references. Relative report and review paths resolve from the
case-manifest directory. The command selects exactly one completed review per
case and rejects stale, incomplete, duplicate, malformed, or digest-changed
records.

The manifest policy states minimum review, repository, reviewer, and positive
decision counts plus maximum false-positive basis points, median effort, and
nearest-rank 90th-percentile effort. It has no implicit default. Output covers
the complete built-in rule pack: rules that meet every threshold are `active`;
all others remain `probation` with finite reason codes. `invalid` decisions are
false positives, while `valid` and `accepted-boundary` decisions count as
positive adjudications.

`rigor gate --mode ratchet` and `--mode zero` require `--maturity`. The gate
also requires repository policy schema 1.3 to bind the maturity report's exact
`policy_digest` as `maturity_policy_digest`. It binds both the maturity-policy
and maturity-report digests, counts active and probationary candidates
separately, and lists every probationary rule present in the current report.
Probationary candidates cannot block and cannot be omitted from the artifact.
Observe mode may run without a maturity report and makes no rule-activation
claim. A command-line mode cannot supply an unbound calibration policy while
strengthening repository enforcement.

Repository and reviewer identifiers, measured duration, and effort references
are operator declarations. Schema validation and content addressing detect
unrecomputed changes; they do not authenticate those declarations. Deployments
that need authenticated calibration must add signed custody around the case
manifest and retained evidence.

## Independent campaigns

`campaign-create`, `campaign-run`, and `campaign-compare` freeze independent
inputs, retain attestations, and record disagreements rather than averaging
them away. `campaign-create --purpose promotion` defaults to two required model
witnesses; `--required-model-witnesses` may raise that threshold.

Campaign schema 1.9 freezes the repository Git object format and ignored
inventory in addition to the report input projection. Every `campaign-run`
requires `--provider`, `--model`, `--model-family`, and `--operator`. The exact
identity is content-addressed in the run attestation. Runs from a different
object format or ignored state fail as input divergence. Evidence is collected
again after native adapters; any mutation rejects the run before attestation.

`campaign-run` uses the same native consent flag and sandbox boundary. A run
without declared native adapters remains passive and does not require consent.
Native execution currently requires Debian-family Bubblewrap 0.9.x at
`/usr/bin/bwrap`, with an installed `bubblewrap` association reported by
`/usr/bin/dpkg-query`. That database association is not a repository-signature
or payload-checksum proof; the executable SHA-256 records the actual binary
identity. Missing or changed provenance fails closed.
Custom Git trust options used for campaign creation must be repeated for every
run. A different Git identity is reported as campaign input divergence.
`campaign-compare` accepts the same options for its Git-ignored storage check
but does not execute a new repository audit. Runs sharing a model-family value
or the same provider/exact-model pair join the same transitive correlation
component and count as one witness. Promotion requires an otherwise resolved
comparison with at least two witnesses and two declared operator identities.
The operator field is auditable protocol evidence, not a cryptographic
authentication mechanism.
Each witness retains canonical provider/exact-model pairs; comparison loading
rejects a family or exact pair repeated across nominally distinct witnesses.

`rigor promote` requires both `--campaign` and `--comparison`. It reloads the
durable campaign, runs, reports, and reviews, reconstructs the comparison, and
requires the selected report and review to be members of that exact eligible
comparison before applying the usual current-tree and explicit-write checks.

## Classified residual validation

`rigor residuals-check --root PATH` validates the repository-relative
`coverage-residuals.json` manifest. `--manifest` selects another
repository-relative manifest when a repository adopts the same contract.

The command rejects schema drift, duplicate or unsorted identifiers, source
symbol or guard drift, stale symbol digests, missing public verification tests,
review dates in the future, expired reviews, and any preregistered negative
search match. The command prints a fixed pass or fail status. Trusted callers
can obtain the detailed findings from the Python validator. The focused owner
tests and remote coverage matrix supply the measured coverage evidence.

Run `rigor COMMAND --help` for the exact options supported by the installed
version.
