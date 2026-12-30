# Changelog

All notable changes to RigorFoundry are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The changes since the newest version are the files of
[`changelog.d`](https://github.com/anulum/rigor-foundry/tree/main/changelog.d).

<!-- towncrier release notes start -->

## [1.1.0] - 2026-12-30

### Added

- A page sets RigorFoundry beside the 17 FAIR principles for research software (FAIR4RS,
  version 1.0). It says for each principle what is there today and what is open. It is no
  claim of compliance.
- A page sets RigorFoundry beside the 64 requirements in force of the OpenSSF OSPS Baseline
  (v2026.08.28). It says for each what is there today and what is open, and that no level is
  met yet.
- A page sets the development of RigorFoundry beside the 42 tasks of the Secure Software
  Development Framework (NIST SP 800-218, version 1.1). It says for each task which file shows
  the practice today and what is open. It is no claim of compliance.
- A release carries `rigor-foundry-cle.json`, a lifecycle document of the Common Lifecycle
  Enumeration (ECMA-428): the day of the release, and the end of support of every earlier
  version.
- A release carries `rigor-foundry-ro-crate-metadata.json`, an RO-Crate 1.3 document that
  says what each of its files is, with the download address, the size and the digest.
- A release carries `rigor-foundry-vex.cdx.json`, a CycloneDX 1.6 document of
  vulnerability statements (VEX) about the components of its SBOM. A known vulnerability
  without a reviewed analysis stops the release.
- The SBOM of a release has a serial number and the package URL of the release.
- A release is signed only after a second runner with another Python version has built the
  same packages, byte for byte. `docs/validation.md` has the commands to build a release
  yourself and to compare it.
- A release that fixes a vulnerability of RigorFoundry itself carries the advisory as a
  CSAF 2.0 document with CVSS v3.1 and v4.0 scores and the SSVC decision. The entries stand
  in the reviewed register `.github/security-advisories.json`.
- A tutorial takes one finding from the scan through its review to the repair and the
  comparison of the two reports. CI runs its program.
- A weekly workflow asks the repository of every locked package for its advisories, because some
  stand in no database that an audit reads. `tools/upstream_advisories.toml` holds those that do
  not matter here, each with its reason. `docs/security.md` describes the check.
- An editor that knows development containers can open the repository in one. It holds the
  Python and Node.js of CI and installs the hash-locked environment. A workflow builds it
  and uses it every week.
- Every release keeps its own documentation: the site has it under `releases/vX.Y.Z/`, and
  `releases/latest/` leads to the newest one.
- New checks hold this repository to more rules, in CI, in the local preflight and partly as commit
  hooks. `CONTRIBUTING.md` and `docs/validation.md` describe them.
  - **Code:** basedpyright reads the types beside MyPy. deptry compares the imports with the declared
    packages, import-linter holds five contracts about the direction of imports, and Vulture's
    findings need a reason each. A function has a cyclomatic complexity of at most 10; the older
    functions above it have their own ceilings, which may only fall. pydoclint compares the
    docstrings with the signatures in the same way.
  - **Text:** Typos and British English, every link of the Markdown pages, and the form of every
    YAML, Markdown and TOML file.
  - **Programs beside the package:** ShellCheck, Hadolint and Actionlint read every script,
    container definition and workflow.
  - **Records:** every dependency lock is compared with its input files. The decisions about large
    files and about code without coverage are compared with the files as they are.
  - A warning in a test is an error, unless the test says that it expects it.
- `python -m tools.preflight` runs every static check of the hosted quality job, read from its
  workflow. A hosted command without a decision stops it.
- CI divides the tests of each interpreter by the durations that the last successful run on `main`
  recorded, and joins the coverage of all parts before it judges it.
- A dependency review runs on every pull request and refuses a new dependency with a known
  vulnerability. Every workflow job first hardens its runner.
- `SECURITY-INSIGHTS.yml` states the facts about the security of the project in the form of OpenSSF
  Security Insights 2.2.0. A test holds each value to a file of the repository.
- `codemeta.json` describes the software in CodeMeta 4.0, with the supported Python versions, the
  direct dependencies and the places for documentation and reports. A check holds its version,
  licence and repository to `pyproject.toml`.
- [The threat model](https://github.com/anulum/rigor-foundry/blob/main/docs/THREAT_MODEL.md) names
  the assets, the trust boundaries, the control that answers each threat and the risks that stay.
- `MAINTAINERS.md` names the maintainer, and `docs/llms.txt` lists every page of the documentation
  for language models.
- Tests compare the published conformance files, the summary of `lockfile-integrity` and the
  task block of a verified finding with approved texts, line by line. `CONTRIBUTING.md` says
  how to change one on purpose.
- The container image of a release is signed with cosign, and its provenance and its SBOM
  are attested. All three are kept in the registry with the image, and the workflow fails
  when one of them is missing. The page on validation shows how to check them.
- The image follows the published release and no longer its tag. An image with a known
  vulnerability of high severity that has a fix is not signed.
- The fuzz targets run for half an hour every week with AddressSanitizer in ClusterFuzzLite,
  and each run goes on from the inputs that the last one found. The build fails when a target
  does not reach the parser that it tests.
- The hosted test partitions run in a random order that comes from the number of the workflow
  run, so a test that depends on another one is found. `docs/ci-testing.md` says how to repeat
  the order of a failed run.
- The hosted tests run once more on Python 3.12 with the declared types of the package checked
  at run time. Six declarations inside the package were narrower than the values that they get,
  and now name them. No result of a command changes.
- The package is tested every week with the lowest dependency versions that it declares, with
  the newest ones that exist, and on an ARM64 machine.
- The package runs on Windows x64: the first setup, the scan, the review records, the gate and
  SARIF. Release 1.0.0 ended there at its start, because it needed the POSIX module `fcntl`.
  - What needs the Linux sandbox or a POSIX file lock is refused there with a message: native
    adapters, the execution of an import and the durable records for the Cyber Resilience Act.
  - CI runs the tests of the Windows parts on Python 3.11, 3.12 and 3.13.
- The VS Code extension has a package for Windows x64 beside the one for Linux. It holds every
  process that a scan starts and ends all of them with the scan. The packages come from a
  verified build, as [the page on the extension](https://github.com/anulum/rigor-foundry/blob/main/docs/vscode-integration.md) says.
- Three rules are proved in Lean 4: an answer that a condition reached while facts were unknown
  stays when they become known, no UUID is consumed twice in a permit ledger, and one trusted key
  counts as one reviewer. A test holds the package to the answers of the proved models. The page
  "Formal verification" says what the proofs leave out.
- `pylock.toml` holds the development environment in the form of PEP 751, with the versions
  and files of the hash locks. The distribution job installs the built wheel into it.
- `python -m tools.check_accessibility` checks every page of the built site against WCAG 2.2
  A and AA with axe-core 4.14.1 in Chrome, before the site is published. The method is the
  one of PROBANTIA.
- `python -m tools.check_api_breaks` compares the public Python API with a base commit and
  refuses a break that no changelog entry names. A stable name breaks only with a new major
  version. A name that no release has yet may change without an entry.
- `python -m tools.check_doc_examples` runs every Python example of the pages and the
  docstrings. Where an example needs a value of the calling application, mypy checks it
  against the declared type.
- [First repository](https://github.com/anulum/rigor-foundry/blob/main/docs/getting-started.md)
  shows the scan, the report and the review records from Python.
- `python -m tools.check_prose` reads the text of every Markdown page with Vale 3.33.2 and
  refuses phrases that say nothing. The rule is the one of SYNAPSE CHANNEL.
- `python -m tools.check_registers`, a pre-commit hook, needs an entry in
  `coverage-residuals.json` for each guard that a comment takes out of the coverage
  measurement, and the comment for each entry about a guard that no input reaches.
- `python -m tools.mutation_gate` changes the modules that decide about trust one operator or
  constant at a time and requires that their tests notice. It runs every week against
  recorded floors.
- `rigor attempt-judge` (provisional) judges one attempt of an operation from the
  evidence bundle that a coordination hub signed, and signs an in-toto statement about it
  with the operator's `rigor_gate` keys. It admits, or refuses with one of twelve published
  reasons, or ends with 3 when genuine evidence does not suffice for a judgement.
  It needs Synapse Channel 0.99.82 or later.
  `docs/attempt-statements.md` describes the form and every reason.
- `rigor doctor` (provisional) says whether the package, Git, the tracked policy, Bubblewrap and
  the declared adapters are ready, with a remedy for each that is not. It writes nothing into the
  repository.
- `rigor policy-check` (provisional) checks a draft or tracked policy and prints every fault with
  its place and a hint.
- `rigor scan-revision` (provisional) scans the exact bytes of a named commit in a checkout of its
  own, outside the repository. It also reads repositories with SHA-256 commits.
- `rigor scan-provenance` (provisional) records PyPI and SLSA attestations and named Scorecard
  checks beside an audit report. The new extra `provenance` installs what it needs.
- `rigor sbom-import` reads the SPDX 2.3 statement that BuildKit attaches to a container image
  (`--format spdx-2.3-oci`, provisional).
- `rigor import-sarif` (provisional) imports one SARIF 2.1.0 file of CodeQL, Semgrep, Trivy or
  ARCHITECTURA into a report of its own. The import belongs to one commit and has limits for the
  whole file. Each result becomes an `unreviewed` candidate at a tracked file, an observation, or a
  skip with its reason. The audit report, the rules and the SARIF export stay as they are.
- `rigor import-sarif --execute` runs Semgrep itself in the sandbox on the tracked content and
  imports its result as `executed`. A second file binds the result to that run, and
  `rigor verify-import` checks that both belong together. It needs Linux.
- Every SARIF rule has a full description, help and a link to
  [the rule catalogue](https://github.com/anulum/rigor-foundry/blob/main/docs/rule-catalogue.md). 23 rules relate to one entry each of CWE List 5.0, as
  `relevant` and never as `equal`. An unmapped rule claims no CWE.
- A workflow uploads the audit of this repository to GitHub code scanning on every push to `main`.
- `rigor plan-admission` (provisional) signs the admission of a planned change as a DSSE envelope,
  with the operator's Ed25519 and ML-DSA-65 keys over one message. It refuses a blocking finding, a
  patch that does not replace one whole item, and definitions that differ from the graph before
  the change, which `--prior-definitions` names.
- `rigor_foundry.jcs` writes JSON in the canonical form of RFC 8785, numbers included, and refuses
  what that form cannot hold.
- `rigor_foundry.operator_keys` loads the operator's private keys with the checks that
  `rigor cra-pack` had: a private file with one link that does not change while it is read.
- Provisional Python modules prepare governed changes: rules and decisions that are bound to their
  sources, signed semantic reviews, inventories and task contexts, dispatch permits with a ledger
  of their use, and campaign admission. They grant nothing by themselves, and the
  earlier interfaces stay as they are. The pages from [Rule-chain candidate
  inspection](https://github.com/anulum/rigor-foundry/blob/main/docs/rule-chain-candidate.md) to [Campaign admission](https://github.com/anulum/rigor-foundry/blob/main/docs/campaign-admission.md)
  describe them.
- Two offline verifiers judge the policy and the evidence of a witness for a permit ledger. Both
  are switched off: their lists of accepted profiles are empty. See
  [Permit anchor verification](https://github.com/anulum/rigor-foundry/blob/main/docs/permit-anchor-verification.md).
- A project registry can name the folders of session logs and handovers for each project, also in a
  folder of the owning group. See [Record folders](https://github.com/anulum/rigor-foundry/blob/main/docs/record-folders.md).
- `rigor release-export` and `rigor release-stage` (provisional) make six documents about the
  standards and practices of a release, from the result of an audit and not by hand. [The page on
  conformance evidence](https://github.com/anulum/rigor-foundry/blob/main/docs/addendum-g.md) shows the whole way.
  - A committed file names the claims and cannot state a status. Each status follows from the
    audit, the repository profile and the newest hosted run of the commit. COMPLIANCE.md lists
    standards that are only targets apart from the claims.
  - The input is refused when its files name different commits or repositories. The documents
    bind the SHA-256 of each file that they were made from.
  - Name, version and licence come from `pyproject.toml` or the root `Cargo.toml` and the date
    from `CHANGELOG.md`. Both manifests have to agree when both declare the project.
  - A public project under its own licence (`LicenseRef-`) can have them too, when the snapshot
    says that the repository is public and the commit holds the text of the licence.
  - A rehearsal says in each document that it proves nothing, and no check accepts it.
- `rigor release-commit` checks that the commit of a release adds only these documents to the
  audited commit. It refuses documents that the statement does not bind, a changed part of
  `README.md` that people wrote, and a tag of another version.
- `rigor conformance-sign` signs the conformance statement with the operator's Ed25519 and
  ML-DSA-65 keys. It refuses a rehearsal, a file that the statement does not bind, and another
  repository or commit than the ones named.
- `rigor profile-lock` writes the profile lock that the documents need, from the project profile,
  the repository profile, the registry and the signed packs. It lists contradictions and writes
  nothing then. `rigor project-profile-seal` computes the digests of a project profile that was
  written by hand. Before, only a Python program could make either.
- `resolve_effective_profile` can take the facts of a repository: its profile, the registry and its
  kind. The lock then applies the controls that `rigor standards-audit` applies, and an unknown
  applicability blocks it. Such a lock has the provisional schema 1.2. Other locks keep their
  bytes.
- `rigor adapter-statement` says what a gate tool was in one run, and `rigor adapter-locks`
  measures the runs again and locks the statements that hold. [The page on these
  locks](https://github.com/anulum/rigor-foundry/blob/main/docs/adapter-statements.md) defines the digests for other programs.
- `python -m tools.capture_release_facts` writes the settings of a repository and the results of
  every workflow job of a commit from GitHub's and PyPI's answers. An answer that it cannot read
  ends it without a file.
- `rigor scan` and the new command `rigor lockfile-integrity` (provisional) read every tracked
  lockfile and say how the content of each entry is pinned: by a digest, by a full commit, by a
  path inside the repository, or not at all.
  - They read the lockfiles of npm (versions 1 to 3), Yarn 1 and later, pnpm, Cargo (v1 to v4), Go
    with its workspaces, Poetry, Pipenv and PEP 751 `pylock.toml`. Each kind is read as its own
    tool reads it, and the test files come from real releases of these tools.
  - Missing, weak and malformed digests, moving references to a repository, another origin than the
    declared registry, and paths out of the repository become candidates (`SC004` to `SC010`,
    `SC012`). A lockfile that cannot be read is refused by name (`SC003`) and never looks clean.
  - `SC011` compares the manifest that a Poetry or Pipenv lockfile records with the tracked one, and
    `SC013` compares the files of local npm and Python archives with their digests.
  - The rules are in maturity probation. [Their page](https://github.com/anulum/rigor-foundry/blob/main/docs/lockfile-integrity-rules.md) states every
    limit.
- `rigor scan` reads GitHub Actions workflows and composite actions: an action that is not pinned
  by commit (`GA001`), untrusted text in a command (`GA002`) and a checkout of a pull request with
  the rights of its target (`GA003`). A file that it cannot read is named (`GV006`).
- `rigor scan` reads the Python cells of tracked Jupyter notebooks without starting a kernel. The
  rules for security, reliability and privacy apply to every cell, others by the folder. [The page
  on notebooks](https://github.com/anulum/rigor-foundry/blob/main/docs/jupyter-notebook-analysis.md) says which. A notebook that it cannot read is
  named (`GV005`).
- `rigor tier0-audit` (provisional) audits one commit of a repository against the ratified
  repository standard, all 133 rows, without a network call. [The page on the command
  line](https://github.com/anulum/rigor-foundry/blob/main/docs/cli.md) describes every option and what a row counts.
  - It reads the profile from the path that you name and refuses another digest than the pinned
    one. The result (`rigor.tier0.v3`) names the digest of every input and of the rules.
  - The settings on GitHub and the state on PyPI come from a captured snapshot. A row that needs
    a fact which nobody read is `check`, and never met or failed.
  - A row counts what a workflow, a commit hook, Make or a configuration runs. A remark, a page or
    a list of dependencies that only names a tool shows nothing.
  - The rows on code start at first-party source in any language that the audit knows, also at the
    steps of a composite action. The result names the languages that a row leaves out.
  - `--baseline` compares with an earlier result and fails when a met row is lost.
    `--decision-record` takes out rows that an approved decision of the owner names, and
    `--repository-profile` says whether the software is for sale.
  - `--sarif-out` and `--code-scanning-sarif-out` write the result as SARIF 2.1.0.
  - The rules were taken over from the ecosystem's reviewed checker and gave its results for 169
    repositories. They are stricter about the signature of the commit, which has to verify
    against a pinned list of signers (`--allowed-signers`).
- `rigor standards-audit` (provisional) audits one commit against the StandardPacks of a pinned
  registry of 59 standards and 30 engineering practices, and computes the result of
  `rigor tier0-audit` in the same run.
  - It admits a pack only when it equals what the registry compiles to, has an admitted licence and
    verifies against the supplied trust store.
  - It decides for each control whether it applies, from the registry, the condition of the control
    and the repository profile. A fact that the profile does not state makes the answer `unknown`.
    Version 2 of the profile can also state the kind of the repository, such as `website`.
    A name of a scope domain or of a kind that the registry does not have is refused.
  - A claimed standard needs evidence: met rows of the audit, files of the commit with their
    digests, a mapping of practices, or a signed assessment by independent reviewers.
  - Blocks of the result say which rows prove a practice, whether the generated pages are what
    their generator writes, whether the newest release has its provenance, whether the copyright
    years are right, and whether the standards may be published. The last block, `eligibility`,
    lists everything that is open. It is never met yet, because nothing binds the signature of a
    pack to its maker.
  - An input from outside the commit counts only when its digest is pinned. `--dry-run` admits
    others and labels the result.
- `tools/workflow_rights.toml` records every workflow job that may do more than read the
  source, with its rights and the reason. The guard of the workflows refuses a job whose
  rights differ from its entry, one that states no rights at all, and an entry that no job
  needs any more.

### Changed

- **Dependencies:** The package needs PyYAML 6.0.3 or later, below 7, beside `cryptography`. The
  range of `cryptography` is `>=50,<52`; 1.0.0 took only release 49.
- **Licence:** The package is under `Apache-2.0 AND AGPL-3.0-or-later`. Release 1.0.0 was under Apache-2.0
  alone. The modules with the rules of `rigor tier0-audit` keep the AGPL-3.0-or-later of the
  program that they come from; every other module of the package stays under Apache-2.0.
  - `REUSE.toml` lists these modules by their exact paths with the reason, and the header of each
    file names its licence. The package ships both texts.
  - The container image holds both texts too, and its label names both licences.
- **Rules:** The rule pack is `rigor-foundry/1.33.0`; 1.0.0 had 1.17.0. A scan can list new
  candidates from the rules for lockfiles (`SC003` to `SC013`), for GitHub Actions (`GA001` to `GA003`, `GV006`)
  and for Jupyter notebooks (`GV005`). The earlier rules find what they found: on the tree of
  1.0.0 and on one of December 2026 both versions list the same candidates with the same
  identifiers.
- **Reports:** The audit report has schema `1.4`. The new field `related_anchors` holds a second exact place
  of a candidate, such as the line of `go.mod` that asks for a version which `go.sum` does not
  list. SARIF exports it as `relatedLocations`. `rigor report-diff` still reads reports of
  schema `1.3`.
- A change is recorded as a file of its own in `changelog.d`, and a release collects the
  files into `CHANGELOG.md`. `python -m tools.check_changelog` builds that section on every
  push without writing it. It refuses an entry that was written past the files, and one that
  tells a change of something that the newest release does not have.
- A file that is added or changed ends its copyright lines in the current UTC year. Files
  that nobody touches keep the year that they have. The header check read one fixed year
  before and would have refused every file of 2027.
- A release begins only when the hosted checks of its tagged commit have succeeded. A tag on
  a commit whose checks failed, were skipped, still run or never ran builds nothing.
- The tag `latest` of the container image stays with the newest version when a release of an
  older line follows it.
- The documentation site is replaced only by a run for the newest commit of `main`. A run
  that somebody started for a tag or another branch could publish older pages before.
- A release that somebody other than the owner tags or publishes ends with a failed run and a
  message. The jobs that publish were skipped without a word before.
- A release is built and signed by its own workflow, `build-release.yml`, when its tag is
  pushed. The signing job has no checkout and no tool of the build. One signed SLSA
  provenance covers every file of the release and is one of its assets; the separate
  Sigstore bundle of each distribution is gone.
- The publication to PyPI takes the released files after it has checked their provenance.
  The job that holds the publishing identity no longer builds or signs anything, and it
  cannot write to the repository.
- An adapter lock takes the version of a Python distribution in its normal form, such as
  `26.0` or `0.2.0.dev1`, beside a semantic version. Before, such a tool could not be
  locked. Locks that exist keep their digests.
- An execution authority and an execution ledger state in the record itself what they do not
  do. `ExecutionAuthority` carries `authority_notice` and `ExecutionLedger` carries
  `execution_notice`, both under schema `1.1`. The digest of the record covers the notice,
  and a record of schema `1.1` without the exact text is refused. Records of schema `1.0`
  are read as before, with their fields and digests. RigorFoundry 1.0.0 refuses records of
  schema `1.1`.
- The container image installs an exact version of Git and names its account by the number 10001,
  which a host can read without the list of users in the image.
- The container image of a release has no tag before it is scanned, signed and attested, and
  the workflow fails when a tag names another image than the signed one. The image needs the
  provenance that the release workflow signs, so a release made by hand gets none.
- The development locks hold the newest compatible releases of 29 December 2026, among them
  mypy 2.5.0, Ruff 0.17.8, basedpyright 1.40.3, Hypothesis 6.179.0, uv 0.14.0, maturin
  1.17.3, coverage 7.18.1, Syrupy 8.0.2, Typeguard 4.8.0 and Semgrep 1.190.0. The packages of an
  installed RigorFoundry are not affected.
- The development packages of the VS Code extension are at their newest compatible releases,
  among them ESLint 10.17.0, Prettier 3.10.3, typescript-eslint 8.79.0 and vsce 4.1.1. CI
  tests the extension in VS Code 1.151.1 beside the oldest supported version 1.125.0.
- The documentation site asks no other site for anything. It loaded fonts from Google and the
  numbers of the repository from GitHub on every visit.
- A line of code that is too long for the page continues below, so no block has to be
  scrolled sideways.
- The package index shows RigorFoundry as Beta. It said Pre-Alpha, also for 1.0.0, although the
  public contract of 1.0 is frozen.
- The text of a release on GitHub is its section of the changelog. It was a list of pull
  requests until now. When the section is longer than the 125,000 characters that GitHub takes,
  the text has the first sentence of each entry and a link to the section.
- The workflows and the GitHub Action run the newest patch releases of Python: 3.11.18,
  3.12.16, 3.13.18, 3.14.11 and 3.15.3. The Action used 3.12.11 until now. The Windows and
  macOS jobs get theirs from uv 0.14.0.
- `python -m tools.check_action_pins` refuses a Python version that the workflows, the
  Action and the pages name in more than one patch release.
- The required checks of the interpreter tests are called `test (3.11)`, `test (3.12)` and
  `test (3.13)`, without a patch release, so a newer one leaves the names as they are.
- The workflows use codecov-action 7.2.0, action-gh-release 3.1.1, harden-runner 2.24.1,
  Cosign 3.1.7 and Node.js 26.15.1, and the newest builds of the images of the fuzzing
  job, the registry test and the PyPI publisher (gh-action-pypi-publish 1.14.3).
- The container image starts from the `python:3.12-slim` build of 19 December 2026 and takes
  its Debian packages from the snapshots of 24 and 25 December 2026.
- The adapter for OSV-Scanner is tested with 2.8.1.
- `benchmarks/adapter_profiles.py` states the mean wall time of each adapter profile with
  its uncertainty, evaluated as in JCGM 100:2008: the number of runs, the experimental
  standard deviation, the standard uncertainty, the coverage factor from Student's t for
  95 %, the expanded uncertainty, and what the statement does not cover. The output has
  schema version 1.1 and keeps every field of 1.0.
- `--iterations` of this benchmark takes 2 to 20 runs. It refuses a single run, whose
  scatter is unknown.
- `import rigor_foundry` loads its public names at their first use. An import of one module,
  such as `rigor_foundry.models`, no longer loads the scanner and the command line. The names,
  their objects and the modules they come from are the same as before.
- The pinned tools are Trivy 0.77.0, OSV-Scanner 2.8.1, Typos 1.53.0, Buildx 0.39.1
  with BuildKit 0.35.2, and the CodeQL bundle 2.27.7. The workflows use
  `actions/checkout` 7.0.1.
- The `native` extra accepts tree-sitter 0.27.
- The commit message guard reports a subject longer than 72 characters as a note and accepts
  the commit.
- The README ends with the PROTOSCIENCE logo above the ANULUM "aaa" mark and the Fortis Studio
  logo. `docs/assets/brand/` holds the owner's brand kit, and `REUSE.toml` states its licence. The
  images load from full addresses, so they also show on PyPI.
- The development of the VS Code extension moves from Node.js 22 to Node.js 26.15.1, the current
  release with long-term support.
- `rigor report-diff` emits schema 1.1 and reports related-anchor changes
  for retained candidates when both inputs use audit report 1.4. Historical
  report-diff 1.0 records still replay with their original digest.
- `rigor sarif --profile github-code-scanning` emits a GitHub code-scanning
  profile of the SARIF export with only reviewed `valid` results, declared counts
  of the omitted states and the canonical document's digest. It refuses GitHub's
  documented upload limits, and more than 5,000 results, before writing anything.
  The default export is unchanged.

### Removed

- The package no longer offers the extras `dev` and `docs`. They named the tools of a
  contributor and are now dependency groups of `pyproject.toml` (PEP 735).

### Fixed

- A JSON record that holds a field which its schema does not have is refused, and the message
  names the field. Until now such a field was passed over without a word in a policy's
  `native_audits` and `audit_domains`, in reviews, trust stores, Git trust policies, effective
  profiles, project profiles, assessments, campaigns, claims, execution records, compliance
  maps, the adapter catalogue and the language matrix. A misspelt `timeout_seconds` meant the
  default limit. The schemas and their versions do not change, and every record that this
  product writes is read as before.
- An edge of a cross-repository campaign whose `edge_digest` differs from its content is
  refused, and so is an assisted review whose `evidence_digests` are not those of its
  candidate. Both recorded values were passed over until now.
- A policy, report, candidate or review whose JSON spells half of a character, such as
  `"\ud800"`, is refused with a message that names the field. A policy and a review were
  accepted in many places until now, although no file can hold such a text, and a report
  ended in the error text of Python's codec.
- The four fuzz targets reach their parsers. They changed random bytes, which are hardly ever
  a JSON object, so ten million inputs covered 31 to 36 points of each target. They now change
  the values of a record that the parser accepts and cover 55 to 724 points in one minute. The
  `Fuzz` workflow fails when a target covers less than its floor.
- The published site drops files that `main` no longer has. The step that was to remove them
  named an option that Git does not know, and it hid the error.
- The task block of a verified finding lists the acceptance gates below their heading. They
  stood beside it, so a reader could not tell them from the other fields.
- `python -m rigor_foundry.cli` runs the command. It did nothing before and ended with 0, which
  reads as a check that passed. `rigor` and `python -m rigor_foundry` always ran it.
- `rigor oscal` exports assessments that were reviewed. Every `pass` and every
  `accepted-risk` was refused until now, because the command had no way to name the trust
  store with the keys of the reviewers. `--review-trust-store` names it and may be given
  several times; the signatures are verified again before the export.
- The page about compliance maps says what the count of independent reviewers can tell and
  whom the maker of a trust store has to enrol.
- A list or an object where a document names its schema version, state, decision or similar
  choice is refused like any other unknown value. The readers of the audit policy, of the
  release records and of other documents ended with a `TypeError` instead.
- The version call of a native audit profile may take as long as the policy's
  `timeout_seconds`. It ended after 30 seconds, so a scan on a busy host could be
  reported as `version-unavailable` although the policy allowed more time.
- A busy host no longer ends short helper calls. Each query that identifies the sandbox ended
  after five seconds and a Git command after 30. Each may now take 300 seconds; for a sandbox
  query the policy's `timeout_seconds` counts when it is longer.
- The output check of the GitHub Action gives each Git call 1800 seconds. It gave ten, so a busy
  runner could end the Action before the scan.
- A failed transfer of a pinned tool no longer ends a hosted run at the first attempt. The
  installers try five times, with growing waits, and keep the wait that `Retry-After` asks for. A
  client error, another host and a wrong size stay final. Every curl call of the workflows and
  actions repeats a failed transfer and has time limits.
- The profile `osv-lockfile-offline-json-v1` finds its database with OSV-Scanner 2.5.1 and
  later. Release 2.5 renamed the cache folder `osv-scanner` to `osv-scalibr`, and the scan
  ended as `partial` with `scan-errors`. Both layouts are read, the new one first.
- The audit of this repository accepts a `.venv` that is a link to the environment which the
  checkouts of a project group share, when nobody else can write there. Every other link stays
  refused.
- The black ANULUM company logo carries the licence of the owner's marks,
  `LicenseRef-Owner-Supplied-Emblem`. `REUSE.toml` gave it `Apache-2.0`.
- The internal storage of records refuses a lock folder that is a link or no folder with its own
  message. It ended with the error of the system, `NotADirectoryError`. It also refuses a host
  without `O_DIRECTORY` or `O_NOFOLLOW` instead of opening paths without them.
- An installer of a pinned tool leaves a temporary file alone that another installation has
  put at the same place.

### Security

- An audit no longer starts programs that the audited repository names in its own Git
  configuration. Release 1.0.0 started two kinds of them, for example in `rigor scan`, with the
  rights of the person who runs the audit: a content filter (`filter.<name>`) when Git had to
  compare a tracked file again, and the program for a connection (`core.sshCommand`) when an
  object was missing and the repository called itself a partial clone.
  [GHSA-4q38-vm58-w99f](https://github.com/anulum/rigor-foundry/security/advisories/GHSA-4q38-vm58-w99f)
  describes it and names a workaround.
  - A clone does not bring such a configuration along. This concerns a folder that came in
    another way, such as an unpacked archive or a shared directory.
  - Filters of submodules and programs for signatures are switched off too, and the GitHub Action
    no longer starts a filesystem monitor of the repository in its check of the output paths.
  - A file that a filter would change counts as changed when Git has to read it again. A file of
    Git LFS does not, when its bytes are the ones that its pointer names. An audit of a partial
    clone no longer fetches a missing object: it says that the command failed.
- No job that builds a release restores a package cache any more. Another run of the
  repository could have stored a changed file there. The CI workflow guard requires it.
- The VS Code extension takes the program that it starts (`rigorFoundry.executable`) from the user
  settings only. Before, the settings of the opened repository could name another one. The
  extension never ran in Restricted Mode, so this concerned a folder that the user had trusted,
  for example to scan it.
- The development locks take pymdown-extensions 14.1, which ends four advisories about
  endless or very slow processing of crafted Markdown (GHSA-f37v-jhx3-fwrv and
  GHSA-rqp6-q632-qw36, high; GHSA-prvm-5m5m-wh9v and GHSA-w87c-rh4m-rw6g, medium). The theme
  of the documentation asks for the package. The site switches on none of its extensions,
  and no released package of RIGOR contains it.
- The editor lock takes markdown-it 14.5.0. It repairs GHSA-jjvp-r8pp-c49x (high), quadratic time
  for the labels of links and images, and a further case of quadratic time without a number.
  Only TypeDoc uses it, to build the documentation of the extension from our own source files.
  The packaged extension does not contain it. The npm audit does not report the advisory.
- The guard of the workflows refuses a workflow or an action that reads a stored secret. The
  project stores none, and the security page says how keys are kept and replaced.
- The job that builds the documentation of a published release no longer restores a cache. The
  workflow guard now refuses a cache in every job that can run for a release or a version tag.
- The security workflow compares every dependency lock with the OSV database, which also lists
  malicious packages. Until now it asked only for vulnerabilities.
- The sandboxed tool of every built-in profile no longer inherits the descriptor
  Bubblewrap was run from, nor the caller's standard input.
  - `stream_process` opens the attested Bubblewrap itself and runs it through
    that process's `/proc/<pid>/fd` link. It closes the descriptor once the exec
    is done.
  - Only the descriptors passed on purpose reach the sandbox, and standard input
    is `/dev/null`.
  - A link the child may not open is refused as `SandboxLaunchRefused`, with no
    fallback to another path.
- The container image takes its Debian packages from the security snapshot of 24 December
  2026. Since 1.0.0 that brings repaired releases of OpenSSL (CVE-2026-107494,
  CVE-2026-124709), glibc (CVE-2026-136270), shadow (CVE-2026-150246), Zstandard
  (CVE-2026-124851), Kerberos, PCRE2, Perl, SQLite and libssh2. The base image stays pinned
  by its digest.
- The npm audit of the VS Code extension runs through a gate that accepts a finding only
  under an unexpired waiver in `.github/dependency-waivers.json`. A waiver names one advisory
  on one development-only lock path and version, resolved by exactly one direct development
  tool, and lasts at most seven days. The dependency-waiver guard refuses every other waiver,
  all Python waivers and expired ones.
  - The register holds no waiver. The TypeDoc 0.28.20 command calls a function that
    minimatch 11 made private (TypeStrong/typedoc#3150), so a program of the extension hands
    TypeDoc the source files, and no tool needs an affected minimatch any more.
- The development lock of the VS Code extension takes repaired releases of these packages. No
  package of the extension itself changes.
  - glob (GHSA-3g3m-2fjr-6pw4, GHSA-qxr8-q827-836c, GHSA-w4g8-mp59-hhc3,
    GHSA-c239-qjhw-c3qg), minimatch 11 (GHSA-g3hv-75wg-m249, GHSA-cf2h-pxjq-68xw,
    GHSA-c859-jr93-m5j4, GHSA-j45f-28x4-x885), cross-spawn
    (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh), parse5 (GHSA-wp8c-jm64-5g84) and semver
    (GHSA-rfgr-cjwv-66j6). js-yaml (GHSA-2883-xcg3-v3hh) is no longer in the lock.
  - `@isaacs/nonrecursive-glob-match`, brace-expansion, path-scurry, flatted, markdown-it and
    linkify-it, whose advisories the npm audit does not report.
  - A test holds the overrides, so no other package can take an affected copy.
- Semgrep and the packages that only it needs have a lock and an environment of their own,
  because every release of Semgrep pins dependencies with published advisories.
  - The repository policy scan and the scanner tests use this lock. The scan has no network, a
    read-only file system and no privileges, and it refuses to start when it finds a network
    or a workspace that it can write to.
  - `requirements/semgrep-overrides.in` puts repaired releases in place of the versions that
    Semgrep asks for, so the lock installs with `--no-deps`. `make lock` makes it with `uv`, as
    pip-tools cannot replace a version that a package demands.
  - starlette, python-multipart, bracex and wcmatch end eight advisories that stand only in
    the repositories of these packages. python-dotenv 1.2.5 repairs GHSA-3f4c-pq79-c39p
    (CVE-2026-142609, high). No check of this repository calls the affected command.
  - anyio 4.17.0 repairs GHSA-g36m-r6gw-cj73 and GHSA-rj4j-hmqp-rh3q: a single path given to a
    process call went through the shell, and a link could take the place of a local socket.
- The hash-locked requirements take filelock 4.7.0, which repairs GHSA-fmp2-7mgr-gp5h, and
  mkdocs-material 9.8.3, which repairs two advisories of a plugin that the site does not use.
- The pinned Trivy is a release with Go's mitigation for CVE-2026-111943, which distrusts
  certificates.
- `SECURITY.md` says what the waiver manifest may hold: short waivers for development
  packages of the extension's npm lock. It said that the manifest is empty.

## [1.0.0] - 2026-07-21

### Added

- An internal release-quorum certificate binds one exact release candidate to
  its historical-tree replay resolution and temporary-rollback proof, its
  attestation-campaign run and model-witness quorum, an independent reviewer
  quorum of unique trusted signatures, the published wheel, source, and SBOM
  digests, and the signing, provenance, and documentation references. The
  content-addressed record refuses construction whenever any gate is unmet and
  never counts unsigned, untrusted, expired, or duplicate reviewer material.
  Its schema stays internal to release governance rather than entering the
  frozen public compatibility contract. A `tools/seal_release_quorum.py` driver
  seals a certificate from a release-evidence manifest — running the
  representative campaign live and loading the campaign, reviewer, and
  trust-store evidence — or verifies a sealed certificate, without adding any
  frozen `rigor` command.
- A digest-bound proposed-1.0 compatibility contract classifies and ratchets
  the stable package-level Python imports, every installed CLI command with its
  option and positional spellings, and 61 explicitly inventoried schema
  versions. AST completeness guards reject unclassified non-private top-level
  schema-version declarations and bare literal `schema_version` gates in
  production serializers or parsers. `rigor contract` emits the exact manifest
  without repository or network access; incompatible wire changes require a
  new schema identifier and explicit migration rather than reinterpretation.

- Optional policy schema 1.4 explicitly activates CR001–CR006 CRA readiness
  candidates over tracked CVD policy and a locked append-only CRA evidence
  snapshot. A bounded no-follow directory manifest and post-replay digest
  prevent mixed-state reports; schema 1.3 and absent/not-applicable scope
  remain inert. Fixed-vulnerability advisory revisions are prepare-only, the
  externally keyed `cra-pack` command emits a real signed StandardPack, and the
  built-in CRA crosswalk preserves supporting, partial, and unsupported
  relations without a compliance claim. All CR rules enter maturity probation.

- Imported-only CRA component inventories validate bounded CycloneDX 1.5/1.6
  and SPDX 2.3 JSON profiles, retain exact source bytes and operator-declared
  coverage, bind Git tree and tracked-content identity, and append explicit
  drift evidence. A complete offline OSV adapter finding can supply exact
  awareness evidence to an explicit `vuln-register` invocation, but never
  substitutes for separately supplied active-exploitation evidence.
- A stable no-network `rigor verify` path verifies signed audit reports,
  reviews, StandardPacks, and model-alias declarations against a separate
  caller-selected key-lifecycle policy. Schema-1.0 bundles and replayable
  results preserve tamper, wrong-domain, revocation, expiry, alias-collapse,
  stale, and unavailable-evidence states without granting assurance, fleet, or
  remediation authority.
- A schema-1.0 content-addressed report-diff record partitions exact candidate
  identities into retained, appeared, resolved, and anchor-changed evidence.
  Deterministic replay binds both reports; compatibility changes and ambiguous
  relocations require explicit operator declarations. The CLI supports
  integrity-verified historical rule packs without treating candidate drift as
  correctness, chronology, regression, or remediation proof.
- An offline CRA Article 14 preparation lane stores strict content-addressed
  product and event records, computes separate vulnerability and severe-
  incident clocks, prepares deterministic stage and user-notice payloads,
  binds operator-supplied receipts and explicit already-provided skips, and
  replays ignored append-only state through eight installed CLI commands. It
  contains no network client and makes no legal, conformity, authority-
  acceptance, or successful-submission claim.
- An API-compatibility rule compares literal module-level Python `__all__`
  declarations with a strict tracked root manifest. Missing, dynamic,
  mismatched, unrecorded, stale, malformed, and non-text states remain anchored
  digest-only review candidates in maturity probation; the rule never infers a
  breaking change from arbitrary source edits.
- A performance/reproducibility rule flags import-bound wall-clock calls in
  Python test assertions unless a local freeze or dominating monkeypatch makes
  the timestamp explicit. It remains an anchored review candidate in maturity
  probation.
- Operations rules flag builtin output in Python library owners and
  credential-named expressions passed to import-bound logging calls. Both
  remain anchored review candidates in maturity probation.
- Scientific/numerical rules flag direct float-literal equality in Python
  tests and supported stochastic APIs used without deterministic local seeds.
  Both remain anchored review candidates in maturity probation.
- Documentation rules flag missing SPDX source headers and explicit public
  package-version guidance that drifts from static PEP 621 metadata. Both emit
  anchored review candidates and remain in maturity probation.
- A workspace-scoped VS Code extension displays structurally checked audit
  evidence and review sources, opens exact tracked-blob spans, runs scans only
  on explicit commands, and delegates canonical review validation to the real
  `rigor` CLI. Strict TypeScript unit tests, a real Extension Development Host
  test, and a hash-pinned VSIX build keep the editor layer outside remediation
  and promotion authority.
- A per-rule maturity schema keeps every rule in probation until an explicit
  adopter policy is met by source-bound completed reviews, distinct repository
  and reviewer declarations, positive adjudications, bounded false-positive
  rate, and retained reviewer-effort references. A real-file case manifest and
  CLI command derive the content-addressed assessment without universal
  threshold claims.
- A deterministic SARIF 2.1.0 exporter exposes every audit candidate, optional
  evidence-review verdict, stable rule/result identity, exact Git anchor, and
  review-derived severity without treating an unreviewed candidate as a defect.
- A tracked module-size decision registry records cohesive responsibility,
  direct production and test-support dependencies, exact lines, and explicit
  reopen triggers for every repository test owner above the policy threshold.
- An explicit descriptor-bound `rigor bootstrap` command creates a trackable
  adopter policy and ignored canonical TODO exactly once. It requires declared
  policy, TODO, review-ledger, source-root, and test-root paths and starts every
  audit domain required rather than inferring applicability.
- API-stability schema 1.1 provides a machine-readable top-level inventory
  that classifies every `rigor_foundry.__all__` name as stable, provisional, or
  deprecated and enforces stable runtime identities, replacement, and
  deprecation-window contracts.
- A first-repository tutorial documents safe bootstrap, policy review, and the
  first read-only scan.
- Policy schema 1.1 can declare a sorted, unique inventory of exact Git-ignored
  paths for bounded `presence` or `file-sha256` capture. Evidence records only
  status, kind, regular-file size, optional SHA-256, and a bounded reason; raw
  content, symlink targets, environment values, and recursive members are
  never retained.
- Every audit candidate now carries a strict machine-verifiable anchor. A
  tracked-blob anchor binds the exact scanned Git blob, content SHA-256, and
  inclusive line span; a repository-tree anchor binds absence and
  repository-wide searches without fabricating a blob identity.
- Candidate excerpts are limited to 512 UTF-8 bytes. Large deterministic
  member sets retain their complete count and SHA-256 identity plus a bounded
  prefix.
- Promotion campaigns now carry content-addressed provider, exact-model,
  correlation-family, and operator identities. Correlated runs collapse to
  one witness, and promotion requires at least two model-family witnesses and
  two operators bound to the durable comparison, reports, and reviews.

### Changed

- The normative digest-dependency graph advances to schema 1.8 and binds
  verification-key policy, caller trust policy, model aliases, detached
  evidence signatures, review evidence, bundles, per-entry results, and the
  aggregate offline verification report.
- Ratchet and zero enforcement require an exact maturity report. Candidates
  from probationary rules remain counted and identified in the gate artifact
  but cannot silently become blocking debt. Repository policy schema 1.2 binds
  the exact calibration-policy digest so an operator cannot weaken enforcement
  with an unbound probation report; enforcement schema advances to 1.3 and the
  normative digest graph advances to 1.3.
- CLI integration construction and cross-command rejection routing now have
  separate bounded test owners instead of one oversized mixed test module.
- `rigor --version`, package `__version__`, and distribution metadata now share
  the import-safe `version.py` owner.
- Report schema 1.3 and scanner version 0.3.0 bind ignored-inventory evidence
  and its digest in addition to anchored candidates and the repository Git
  object format. Campaign schema 1.5 freezes the same evidence and rejects
  mutation during native adapters; promotion rejects stale ignored evidence.
- Digest-dependency schema 1.2 adds the ignored-inventory identity and its
  unconditional report and campaign bindings.
- Dirty tracked files are anchored to the exact worktree bytes inspected by
  the scanner, including binary, non-UTF-8, symlink, and oversized content,
  rather than to a stale stage-zero index object.
- Regular files are read through one no-follow descriptor. SHA-256 and Git
  blob identities are derived in the same pass, and concurrent content,
  pathname, identity, or size changes abort the scan.
- Tracked regular files replaced by dangling symlinks now fail closed, and a
  deleted size-registry owner emits repository-tree GF005 evidence rather than
  attempting to construct an unavailable blob anchor.
- Campaign and comparison schemas advance to 1.8 and model-witness schema to
  1.2. Witnesses store canonical provider/exact-model pairs, derive their
  projections, and reject repeated families or exact pairs across components.

### Fixed

- Canonical review validation rejects severity on every non-`valid` decision,
  so review validation, SARIF export, enforcement, and campaign consumers share
  one fail-closed verdict/severity relation.
- Test-authenticity residual schema 1.2 structurally blocks private static
  imports and offers an explicit high-assurance policy for reserved dynamic
  import and code-generation syntax; it makes no runtime-reachability claim.
- Package publication now grants release-asset write access only to the
  protected publication job so Sigstore bundles can be attached. Owner-confirmed
  recovery may run from the named tag or the repository default branch, but
  always validates and builds its fully qualified tag ref with checkout
  credential persistence disabled. Signing bundles are moved out of the
  distribution directory before attestation and PyPI upload. The signing
  action's broad native release uploader is disabled; one repository-controlled
  step attaches only the two validated bundle paths. Default-branch recovery
  uses a time-bounded PyPI environment policy that is removed after the run.

### Security

- The security-tool audit now carries three exact, machine-validated,
  30-day waivers for MCP server-only vulnerabilities that are unreachable from
  RigorFoundry's fixed `semgrep scan` invocation. At the 2026-07-16 review,
  latest Semgrep 1.170.0 hard-pinned vulnerable MCP 1.23.3; the waivers expire
  on 2026-08-15 and fail the repository audit unless removed or explicitly
  reviewed after an upstream-compatible Semgrep release.
- Durable campaign paths are traversed without following symlinks. Campaign,
  run, comparison, report, and review records must be bounded, single-link
  regular files whose file and parent identities remain stable through read.

## [0.1.1] - 2026-07-16

### Fixed

- Package publication now gates automated release events on the repository
  owner actor rather than the workflow-created draft author. An owner-only,
  explicitly confirmed recovery dispatch binds its Git ref to the requested
  tag and verifies the published release before entering the protected PyPI
  environment.
- CI, release assembly, and PyPI publication now inspect the real built wheel
  and reject package identity drift, missing registry/install guidance, and
  pre-publication status text.
- Public status and installation documentation now distinguish the immutable
  GitHub/GHCR-only `v0.1.0` release from registry-verified Python packages.
- CI-facing repository guards and the composed self-audit now emit only fixed
  pass/fail status, including when validation raises. Secret findings retain
  full SHA-256 path identifiers for trusted in-process consumers without
  exposing candidate values, adversarial filenames, or tracebacks through
  guard output.

## [0.1.0] - 2026-07-16

### Added

- Standalone Apache-2.0-licensed repository, package, CLI, documentation, tests, and
  build configuration recovered from the originating audit lane.
- Evidence-bound candidate, review, enforcement, promotion, and independent
  campaign records.
- Reproducible hash locks, strict repository guards, non-root container image,
  focused local hooks, and CI-owned Python 3.11–3.13 coverage gates.
- SHA-pinned CodeQL, OpenSSF Scorecard, dependency, Semgrep, documentation,
  container, release, provenance, signing, and OIDC publication workflows.
- A repository-owned 14-domain audit policy, executable self-audit controls,
  retained CI evidence, and a dependency-free local-only data guard.
- Digest-bound standard packs, typed project profiles, bounded conditions,
  fail-closed effective-profile resolution, evidence-bound control assessments,
  and advisory remediation plans.
- Typed public/internal/secret variables with opaque provider references,
  finite authorised waivers, contradiction evidence, and exact pack pins.
- Crash-durable ignored internal storage and digest-bound work lifecycle records
  for independent verification and closure.
- Dedicated risk-acceptance waiver identities, exact assessment-body reviewer
  attestations, adapter-domain evidence binding, and command-bound remediation
  and rollback plans.
- Fixed-root Git executable trust policy, version and replacement enforcement,
  and content-addressed Git provenance with its complete verifiable policy in
  reports and campaign contracts.
- A versioned Bubblewrap compatibility policy and structured, secret-free
  provenance binding executable SHA-256, semantic version, required options,
  trusted `dpkg-query` identity, and dpkg-reported package-database fields.
- A component-safe trusted-executable runner with descriptor-pinned execution,
  streaming aggregate output limits, deadlines, and process-group termination.
- A public versioned Ed25519 message encoder with distinct standard-pack and
  reviewer-attestation domains and cross-protocol replay regressions.
- A versioned machine-readable digest-dependency graph, first-class policy and
  review identities, and a strict task-definition-bound work-closure record.
- An expiring classified coverage-residual manifest, public validation command,
  source-symbol binding, public-regression references, and preregistered
  negative searches that prohibit simulated security-boundary coverage.

### Changed

- Product identity, imports, entry points, rule-pack identity, and public
  documentation now use RigorFoundry rather than the originating adopter
  repository.
- The container package source is frozen to an exact Debian snapshot in
  addition to the digest-pinned base image.
- Shared audit primitives and remediation-graph validation were separated from
  their record facades so every production source module remains below the
  repository's 700-line authoring threshold.
- Report and campaign schemas advance to 1.1 so executable provenance is a
  required, integrity-bound input rather than optional metadata. The unchanged
  review-ledger schema remains at 1.0.
- Campaign persistence and TODO promotion require ignored-path checks to
  reproduce the evidence-bound Git identity.
- Enforcement schema 1.1 and campaign schema 1.3 require complete structured
  sandbox provenance, reject unknown envelope fields, and compare full native
  adapter evidence including missing, extra, and duplicate results.
- Campaign schema 1.3 binds tracked-file count, scanner identity, the complete
  Git provenance record, and toolchain identity through one validator used by
  attestation build, durable store/load, and comparison.
- Digest-dependency schema 1.1 adds Git provenance and toolchain identities,
  including their direct report, campaign, comparison, and effective-profile
  propagation contracts.
- GitHub native-audit jobs use Ubuntu 24.04 explicitly and verify the compatible
  Bubblewrap version, dpkg association, option surface, initial sandbox, and
  nested-userns denial.
- Standard packs advance to schema 1.1; pack signatures and verification
  evidence gain schema 1.0 domain envelopes; reviewer attestations advance to
  schema 2.0. Unchanged nested pack components remain at schema 1.0.
- The built-in rule pack advances to version 1.1.0. Its digest now binds an
  explicit schema and pack-version envelope in addition to every ordered rule
  definition; older report identities must be regenerated without fallback.

### Fixed

- Release-tag validation now uses only the Python standard library, allowing
  release, container, and package-publication jobs to validate exact version
  metadata before the project package is installed.

### Security

- Git plumbing ignores ambient `PATH` and `GIT_*` state, rejects symlinked
  executable roots and paths, enforces a supported version interval, and
  revalidates executable identity and SHA-256 before and after every command.
  Repository-local filesystem monitors and hooks are disabled for plumbing
  calls.
- Pack and reviewer Ed25519 verification signs a versioned, length-prefixed
  protocol-domain message. Legacy raw-digest signatures and domainless records
  are rejected rather than accepted through a compatibility fallback.

- Native repository commands execute validated argv with the active locked
  Python environment, mandatory timeouts, bounded output, and no shell.
- Bubblewrap and `dpkg-query` are opened without following path components,
  validated and hashed through retained descriptors, and executed through
  those exact descriptors. Dpkg fields attest database association only, not a
  repository signature or installed-payload checksum.
- Ubuntu 24.04 CI retains the targeted `flags=(unconfined) { userns, }`
  compatibility attachment while keeping global user-namespace mediation
  enabled; the complete Bubblewrap argv, not that AppArmor attachment, defines
  and is bound into the sandbox identity.
- Native Python controls preserve the active virtual-environment launcher
  instead of resolving its symlink to an ambient system interpreter.
- Local preflight subprocesses enforce explicit hard wall-clock timeouts and
  report timeout exit status `124`.
- Git, Bubblewrap, trusted-executable, adapter, rule-pack, digest, and preflight
  tests use public APIs and real process/filesystem behaviour; intentionally
  unreachable fail-closed guards are explicit expiring residuals rather than
  monkeypatched coverage claims.
- Release publication produces a draft for human approval and the publish job
  remains protected by the PyPI environment and OIDC.
