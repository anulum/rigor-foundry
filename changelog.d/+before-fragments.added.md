<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased changes
-->

- `rigor tier0-audit` takes a row out as `n/a` by owner decision. The record named with
  `--decision-record` has to be an approved decision of the owner by its header and to
  list the row for the repository in a line of a fixed form, and the repository's
  `GOVERNANCE.md` has to cite the record's digest. The result names the record.
- `rigor tier0-audit --baseline FILE` compares the run with an earlier result of the same
  repository and exits 1 when a met row is lost or not measured, or when the number of
  open rows rose. It names every changed row and says which stage started. The result
  has the new schema `rigor.tier0.v3` with the digest of the audit rules, what started
  the core rows and the languages of the source. Results of the schemas `rigor.tier0.v1`
  and `rigor.tier0.v2` can still be the baseline.
- `rigor tier0-audit` says for which languages of the source a core row has no answer. The
  result names them under `unjudged_languages`, and the number of met rows never stands
  without the number of those that leave a language out: in the JSON result, in SARIF, in
  the comparison with a baseline, and in the reason of each practice in
  `rigor standards-audit` and `rigor release-export`. No row changes its status.
- `rigor import-sarif --producer architectura` imports the findings of an ARCHITECTURA
  map: dependency cycles, language boundaries and the order of layers. A file with
  another rule, or a run with an exit code other than 0 and 1, is refused.
- `python -m tools.check_registers`, also a commit hook, holds the size decisions and
  the coverage residuals against the files as they are. It also refuses a file above the
  number of lines at which its own size decision asks for a new one.
- `rigor adapter-statement` says what a gate tool was in one run, and
  `rigor adapter-locks` measures the runs again and locks the statements that hold. The
  digests of an adapter lock are defined in the documentation, with an example for other
  implementations. The release export refuses a profile lock whose tools are not those
  of the audit's adapter locks.
- `rigor profile-lock` writes the profile lock that the release documents need, from the
  project profile, the repository's standards profile, the registry and the signed
  packs. Contradictions are listed and leave no file. Before, only a Python program
  could make a lock.
- `rigor project-profile-seal` computes the digests of a project profile that was
  written by hand. Before, only a Python program could make one.
- `resolve_effective_profile` can take the facts of a repository: its standards
  profile, the standards registry and its kind. The lock then applies the controls that
  `rigor standards-audit` applies, for the same reasons, and an unknown applicability
  blocks it. Such a lock has the provisional schema 1.2 and names the repository and the
  digests of both files. Other locks keep their bytes.
- The release documents of a project under its own licence (`LicenseRef-`) may be public
  when a settings snapshot of the same commit says that the repository is, and the commit
  holds the text of the licence. Each document then names it. Before, such a project could
  only be staged in private.
- `rigor conformance-sign` signs the conformance statement of a staged release with the
  operator's Ed25519 and ML-DSA-65 gate keys, as a `gotm.hybrid-dsse.v1` envelope. It
  refuses a rehearsal, a file the statement does not bind, and another repository or
  commit than the ones named.
- `rigor tier0-audit` and `rigor standards-audit` read a second snapshot form,
  `rigor.tier0.snapshot.v2`. It also names the GitHub repository and the commit it was
  captured for, both required. A snapshot of another commit is refused. The first form
  is still read.
- The six release files of `rigor_foundry.addendum_g` say whether they are a rehearsal.
  The input has to state it in the new field `rehearsal`. In a rehearsal each file says
  that it proves nothing. The release verification and the standards audit refuse it.
- `python -m tools.capture_release_facts` writes that snapshot and the results of every
  workflow job of the commit (`rigor.github.jobs.v1`) from GitHub's and PyPI's answers.
  An answer that it cannot read ends it without a file.
- The clause scope resolver `registry-v1-grouped-records` and the memory activation
  binding `project-memory-activation-plan-binding.v3` read the session logs and
  handovers of a project from a folder of the owning group. The earlier versions keep
  their folders.
- The `coordination-resolver` file of a project registry is computed from the registry and
  names the folders of the grouped records (`gotm-project-coordination-resolver.v2`).
  `build_registry_consumer_outputs` takes no payload for it any more. A cutover refuses a
  missing folder of an area or of a group, and lists the folders that only the registry or
  only the file system has. The earlier version can be replaced and restored, but not
  installed again; see [Record folders](https://github.com/anulum/rigor-foundry/blob/main/docs/record-folders.md).
- `python -m tools.preflight` runs every static check of the hosted quality job, read
  from its workflow. Six of them ran only after the push before, among them the workflow
  guard and the format check. A hosted command without a decision stops the preflight.
- `rigor release-stage` stages the six release files, as `python -m
  rigor_foundry.addendum_g` does, without Python's warning about an imported module.
- `rigor release-export` writes the input of `rigor release-stage`
  from the audit result, the profile lock, the captured settings and CI jobs, and a
  committed claims file. The claims file cannot state a status: each one follows from the
  audit, the standards profile and the newest push run of the commit.
  The lock has to hold the repository facts that the audit used. A practice whose rows
  leave a language of the source out is published with the languages it is proven for, as
  in `enforced in CI for Python`.
- `rigor standards-audit` reads the engineering practices of the standards registry.
  The pinned registry is the one of ORDINANTIA `003b1f25`, which compiles 59 standards
  and 30 practices into five packs.
  - The new `practices` block of the result reports the `tier0-audit` rows that prove
    each practice, as the same audit found them. The `controls` block still holds the
    standards alone.
  - A standards profile cannot claim a practice.
  - The registry reader refuses a practice among the standards, a standard among the
    practices, and a practice without a list of checker rows.
- `python -m tools.check_typos` (`make typos`) runs the pinned Typos release, and the
  local preflight includes it. The hosted quality job alone ran it before, so a
  misspelt word was found only after the push. It also holds the prose of every
  Markdown page to British English.
- `python -m tools.check_shell_and_containers` (`make lint-shell`) also runs the pinned
  Actionlint 1.7.12 over the workflow files. Only the hosted quality job ran it before,
  with whatever ShellCheck the runner had.
- `python -m tools.check_import_contracts` runs import-linter 2.18 with the five contracts
  of `tools/import_contracts.toml`: the direction of the main flow, no new circle of
  modules, and named users of the commands, of the packages of others and of programs and
  system calls.
- `python -m tools.check_dead_code` runs Vulture 2.16 and holds each finding to a reason in
  `tools/dead_code.toml`. A new finding fails, and so does a reason whose code has gone.
  Five public names are recorded as open, because nothing here uses them yet.
- The quality job and the local preflight run basedpyright 1.40.2 beside MyPy, over the
  same trees and with the standard rules of Pyright. No finding is recorded as accepted.
- `python -m tools.check_links` checks every link of the Markdown pages with Lychee 0.24.2:
  each push the files and headings of this repository, and once a week the addresses of
  other sites.
- The refusal of a profile with another digest names the revision that the pinned digest
  belongs to.
- The quality job and the local preflight run deptry 0.25.1. The package may import only
  declared packages, and no development tool. The extra `provenance` now declares
  `packaging`, which its verifier imports.
- `python -m tools.check_lock_inputs` compares every dependency lock with its input files
  and with the locks that constrain it. A lock that was not made again after a change of
  its input is named, in CI, in the local preflight and before a commit. So is a package of
  the tests that the job which type-checks them does not install.
- Every warning in a test is an error. A test that expects a warning must say so with
  `pytest.warns`. One warning is fixed: an unclosed SQLite connection in a test.
- `python -m tools.check_complexity_budget` limits complexity with Ruff's rule C901. A
  function has a cyclomatic complexity of at most 10. The 205 older functions
  above it have their own ceilings in `tools/complexity_budget.toml`. A change can neither
  raise nor add one, compared with a base commit.
- `python -m tools.check_text_formats` (`make lint-formats`) runs yamllint 1.38.0,
  PyMarkdown 0.9.43 and Taplo 0.10.0 over every YAML, Markdown and TOML file.
  - Only the three policy files at the repository root apply. A file that its linter
    does not read and a repository without a file of one kind fail.
  - The findings are fixed. Lists that the documentation site showed as running text
    have their blank line, and this file has one heading of each kind per release.
  - The pages of the documentation site are also held to the list rules of
    Python-Markdown. Three pages showed nested lists, a command and a table as running
    text or at another level.
- `python -m tools.check_shell_and_containers` (`make lint-shell`) checks with
  ShellCheck 0.12.0 and Hadolint 2.17.0.
  - It reads every shell script, the shell steps of composite actions and every
    container definition, at every severity.
  - Configuration files, option variables and Hadolint's inline ignore comments
    cannot lower it. An inline ShellCheck directive, an action step in an unknown
    shell and an empty inventory fail.
  - `tools/lint_executables.py` pins both executables by digest. The quality
    workflow and the test shards install them, and the workflow guard keeps both
    steps.
  - The image now installs an exact Git version, runs as the numeric account 10001
    and has an exec-form health check.
- A disabled evidence verdict for offline witness anchors,
  `rigor_foundry.witness_policy_evidence`. It holds the verifier-supplied
  identities of the service and witness computations to the anchor's policy.
  It refuses a shared principal, process instance, key component or envelope,
  a missing host proof and unproven hardware custody. One host with separate
  accounts and software keys is consistent. Every result is labelled
  `verifier-supplied` and grants nothing by itself.
- A disabled offline witness policy verifier, `rigor_foundry.witness_policy`.
  It parses the four-axis profiles and keeps a reviewed list of profile digests,
  empty and pinned. It reports one verdict for an offered policy boundary, with
  any loss on any axis needing an exact owner approval of reduced assurance.
  Approvals are compared with their scope only; nothing calls the verifier, and
  no verdict adopts a policy.
- The witness policy verifier reads anchor payloads (`uwg.anchor.v1`) beside
  rehearsal ones and labels every result with the schema it assessed. Journal
  names, epochs, positions and the leaf are bounded, and an empty interval is
  refused. The first anchor after a genesis has its own structural verdict
  against an owner-held genesis configuration. The verifier is now three
  modules: inputs, transitions and the first boundary.
- The ORDINANTIA receipt's inputs are held against evidence.
  - `--ordinantia-profile` supplies ORDINANTIA's repository profile. Its digest
    must be the receipt's profile lock, it must name the audited repository, and
    it must state its K2 release attestation as exactly false.
  - `--public-inventory` supplies the P12 inventory: canonical, sorted, unique,
    and as many names as the receipt's count. Its pins are dry-run only.
  - Source blobs are read at the receipt's source revision, and decisions must be
    the audit's own. Every input is reported `verified`, `mismatch` or
    `unverified`.
  - A receipt over another subject's inventory is refused.
  - A receipt with no problem, refusal or unverified input and an assessed
    generator is accepted, and only its own exports move to `receipt_covered`.
    The committed signer roster and generator list are empty, so none is
    accepted yet.

- `rigor standards audit` reports a signed ORDINANTIA regeneration receipt given
  with `--ordinantia-receipt` (and, in a dry run, `--ordinantia-receipt-sha256`),
  next to the surface inventory it covers.
  - The receipt must be in the frozen `rigor.standards.ordinantia-regeneration.v1`
    shape. Its signature is authenticated against the review trust policy, the
    reviewer roster and RIGOR's receipt signer roster. Its payload is held
    against the audited commit, the source history, the inventory, the
    repository, the outputs' bytes and their generation headers.
  - `surfaces.generated.receipt` carries the result. The signer roster and the
    reviewed generator list committed in RIGOR are empty, and no input is held
    against independent evidence yet. So no receipt is accepted, and
    ORDINANTIA exports stay unassessed: the receipt is diagnostic.

- `SECURITY-INSIGHTS.yml` (OpenSSF Security Insights 2.2.0) is published,
  with every value resting on a file in the repository.
  - The licence is pyproject's, every contact is MAINTAINERS.md's entry, the
    reporting channel is SECURITY.md's, each tool names the workflow step or
    configuration that runs it, with integration flags taken from that workflow's
    triggers, and every repository URL names a tracked file.
    `tests/test_security_insights.py` holds each of these, and keeps both dates
    no later than the checked-out commit's date in UTC.
  - `tools/check_security_insights.py` vets the document with
    `cue vet -d '#SecurityInsights'` against `spec/schema.cue` of
    ossf/security-insights-spec at commit 701ac2a0 (tag v2.2.0), held to its
    SHA-256. `tools/install_cue.py` installs CUE 0.18.1 after archive and binary
    digest checks.
  - The quality workflow runs the check as a pinned step. The test shards install
    CUE and fetch the pinned schema, so the schema tests run in CI. The CI workflow
    guard refuses removing or weakening either step.

- A pydoclint docstring consistency budget is held in CI.
  - `[tool.pydoclint]` sets the NumPy style, skips short docstrings, and checks
    argument defaults.
  - `tools/check_docstring_budget.py` runs pydoclint's visitor over
    `src/rigor_foundry` and compares the findings with the rules recorded for each
    class and function in `tools/docstring_budget.toml`.
  - A finding that is not recorded fails. So does a recorded one that is gone, until
    its entry is removed. A change cannot add to the record, compared with a base
    commit, so a repaired docstring does not pay for a new finding elsewhere.
  - The gate started with 1,120 findings on 2026-12-18. The record holds 802.
  - The audit's row C23 accepts this record as well as a ceiling for each rule, and a
    gate that is called with a `--base` commit.
  - The gate runs as a pinned step of the quality workflow and as a pre-commit
    hook. The CI workflow guard refuses removing or weakening the step.
  - pydoclint 0.12.0 joins the hash-locked CI requirements.

- The test shards install a pinned strace, so tests can hold a real child at an
  exact system call.
  - `tools/install_strace.py` retains Ubuntu noble's `strace` 6.8-0ubuntu2 by size
    and SHA-256 from Ubuntu Security, and `libunwind8` 1.6.2-3build1.1 only when
    the image lacks it. Its `--verify-installed` mode checks the installed
    executable's digest. A fetch is tried up to three times when the
    connection is refused, reset or timed out, when the body ends before the
    pinned size, or when the origin returns a server error, with one line per
    retry. A client error, a redirect, or a size or digest refusal is final.
  - The editor host action downloads the pinned VS Code archive in its own step,
    under the same policy. Each attempt is a whole new transfer. A transport
    failure or an HTTP 5xx is tried up to three times, and an HTTP 4xx or a
    digest mismatch is final. `tests/test_install_editor_host.py` runs the Linux
    and Windows step scripts against a real local TLS origin. The `test` job
    sets `RIGOR_REQUIRE_PWSH=1`.
  - `.github/allowed_signers` lists the commit signers that verify the history:
    the owner's workstation key until the switch on 2026-12-18, then the shared
    RIGOR-FOUNDRY key Synapse issued. The descriptive naming guard sets aside an
    exact OpenSSH Ed25519 public key, whose base64 can spell a code shape.
  - `tests/syscall_stop.py` holds the child on leaving a chosen call, and lets the
    test make a real change before the child continues.
  - The `test` job sets `RIGOR_REQUIRE_STRACE=1`, and the CI workflow guard
    requires both the variable and the install step.
- The `test` job sets `RIGOR_REQUIRE_FULL_SIZE_SARIF=1`, so the test that makes
  Semgrep's real SARIF exceed the run's 32 MiB cap runs in CI. The CI workflow
  guard requires the variable.
- CI plans each interpreter's test partitions once per run.
  - The plan uses the module durations that the last successful run on `main`
    recorded.
  - A `shard-plan` job writes one plan per interpreter, and every partition reads
    it.
  - A `shard-timings` job records the next durations from that run's own JUnit
    cases, on `main` only.
  - Unknown modules count at the median. An evicted record falls back to another
    interpreter's. With no record, the plan is an announced even split.
  - The plan job proves the test matrix and warns when a partition would pass
    12 minutes.
  - The committed `.github/test-timings.json` and its strategies are retired.

- `rigor standards-audit` reads generation records of the addendum generator.
  - A record holds the scanner document and the blob id of every committed file
    the generator read. The audit reads the files from the source revision.
  - It binds only when its files are exactly the ones the document declares, and
    each is the same regular blob at the source revision and, except `README.md`,
    at the audited commit.
  - The generator's identity is the digest of its package-internal import closure.
  - Every record now reports its generator, and its owner as unverified, because
    the audit holds no verified owner of the repository.

- The addendum generator reads one typed input declaration.
  - It takes the commit, the scanner document, and exactly the committed files the
    document declares: the fixed project files, `pylock.toml` when present, each
    claim's proof, and the workflow of each CI claim.
  - One collector reads them from Git. The generator itself opens no file and runs
    no command, and it refuses a file the document does not declare.
  - The surfaces block now finds a rendered generated header in a file with CRLF
    line endings.
  - RIGOR's own commit is named only when its checkout has no untracked file either.

- `rigor standards-audit` checks generated surfaces.
  - It reads a surface inventory (`--surface-inventory`) and generation records of
    the conformance generator (`--generation-record`).
  - Each record is replayed exactly against the committed bytes, the README
    rendering again to itself, and bound to its source revision, the audited
    repository and its README blob.
  - It requires exact coverage of every tracked generated output.
  - The conformance generator now reads one typed input declaration: exactly 13
    metadata keys, with annotation lines in numeric order.
  - The block records RIGOR's own commit when it runs from a clean checkout.

- `rigor standards-audit` reports a `surfaces` block and an `eligibility` block.
  - **`surfaces`** holds a public repository's tracked files to a committed,
    digest-pinned public-surface policy, evaluated by Git over committed bytes, with
    exceptions that are exact strings scoped to a repository and paths. It lists
    README table rows that advertise `planned` or `aligned` claims, and reports test
    evidence for every promoted claim.
  - **`eligibility`** is recomputed from every gate's block, fail-closed, with each
    blocker listed on its own. It is never eligible yet, because no pack-signing
    authority binds a pass, and no inventory of generated outputs exists.

- `rigor standards-audit` reports a `release` block, the first half of the SLSA
  provenance release gate. It verifies a release's Sigstore bundles in process under
  a pinned trusted root for the release's repository, source commit and tag, checks
  that the signed subjects are exactly the release's distributions from an
  independently captured assets record, binds the annotated tag and the sealed `gh
  attestation verify` record, and classifies the attestation as inline, the
  qualifying reusable-workflow pattern, a qualifying build workflow of the released
  repository itself or unclassified. The certificate has to name a runner that
  GitHub hosts. A build workflow of the released repository qualifies by its own text
  at the source commit, which the block reports condition by condition: the
  signature is made in a job apart from the build, and that job runs only commands
  from a closed list. It never completes yet, and none of its records has a pinned
  digest.

- `rigor standards-audit` reports a `headers` block: the copyright years of the
  commit's headers under the profile's year policy, against a base selected
  only by a release-base record (`--release-base`, `rigor.standards.release-base.v1`)
  or a pull-request base record (`--pr-base`, `rigor.standards.pr-base.v1`) for the
  exact repository and commit, never by a tag. A file changed since the base, and
  the sidecar of one, must end its `© Concepts 1996–` and `© Code 2020–` lines in
  the UTC year of the audit's instant; any other file in 2026 or later. Without an
  admitted base the block is unassessed, and a record is authoritative only when
  pinned. Headers are read from the committed bytes whatever attributes say, and
  a repository with local grafts leaves its base unverifiable.

- `rigor standards-audit` reports a `publication` block: whether the repository's
  standards may be published, computed from the rows of `tier0-audit`, applicability,
  claims and contradictions, with an owner's publication decision
  (`--publication-decision`, `rigor.standards.publication-decision.v1`) for
  applicability sign-off, each `n/a` row, the regulatory determination and the
  inventories of owner decisions and triage, every open item of which blocks. The
  decision binds the exact commit, the audit's profile, repository profile and sets, and
  is current only when pinned. The audit's instant is read once at the
  start of every run and recorded as `audited_at`.

- `rigor standards-audit` holds a signed assessment of a control
  (`--control-assessment`, `rigor.standards.control-assessment.v1`) to the
  control's evidence contract: fresh evidence covering every required adapter and
  type, bound to locked adapters (`--adapter-locks`) and to regular files of the
  audited commit, and enough independent reviewers who signed the assessment with
  active keys of a review trust policy (`--review-trust-policy`) and whom a
  reviewer roster (`--reviewer-roster`) attributes to people other than the
  commit's makers, as the commit's SSH signatures show; an unsigned commit leaves
  no reviewer independent. A review counts only when it holds both at the
  assessment's effective-from instant and at the audit's own clock, recorded as
  `audited_at`. Roster, trust policy and locks have no pinned
  digest yet, so they only diagnose outside a dry run. A promoted claim without an
  assessment stays open; a verified, current and committed `fail` of a bound
  promoted claim is a `gap`. Each control records the route taken and the counted
  reviewers.

- `rigor standards-audit` takes the table of each standard's required `tier0-audit` rows,
  framework standards and badge levels from a pinned evidence map maintained
  outside RIGOR (`--evidence-map`, `rigor.standards-evidence-map.v1`) instead of
  carrying it. Outside a dry run the audit's profile must be the pinned one as well,
  and the refusal names every input that is not; the audit's result must name the
  audited tree's subject, and its digest is recorded. A test or report digest stays
  unresolved even when the claim also cites rows of the audit, artefacts on the checker
  route stay open until RIGOR ties a row's files to the standard, and every claim
  of an unbound profile says so. `CommittedTree.blob` reads names literally.
- `rigor standards-audit` checks the standards a repository claims. It now computes
  the commit's `tier0-audit` result in the same run, with the same inputs, and
  embeds it; the supplied `--tier0-result` is gone. A standards profile read from
  the commit (`--standards-profile-path`) binds its claims to it; one read from a
  file (`--standards-profile`) does not. Promoted claims are checked: the mapped
  rows cited and `y`, each artefact a regular file at the commit with its
  digest, the evidence digest that artefact's or the RFC 8785 digest of all of
  them in order, no evidence digest serving two claims, a practice mapping
  (`--practice-mapping`, provisional `rigor.practice-mapping.v1`) for framework
  standards and a badge level for OpenSSF. A bound claim shown false is `gap`;
  evidence that cannot be verified yet stays `check`, and every reason carries a
  code. `CommittedTree.blob` reads a regular file's exact bytes at the commit and
  refuses links, submodules, directories and path aliases.
- `rigor standards-audit` audits one repository commit against the StandardPacks
  of the pinned standards registry and emits a `rigor.standards.v1` result joined
  to the commit's `rigor.tier0.v3` result. RIGOR recomputes each pack's source
  digest and exact controls from the registry, admits a pack only when it matches
  them, carries an admitted licence and verifies against the supplied trust store;
  without a trust store every pack is refused. It decides each control's
  applicability from the registry, the control's condition and a repository
  profile, reading a missing fact as `unknown`. Every registry control is listed,
  and every one is `check` until an explicit pack-signing binding exists. Packs
  with any SemVer prerelease version or a dry-run source are admitted only by
  `--dry-run`, whose result is labelled, and so is a registry other than the
  pinned one. Each supplied pack is listed with its source digest. The repository
  audit admits the admission module naming the packs' baseline licence.
- `rigor tier0-audit --allowed-signers` pins the SSH allowed-signers file that the
  signed-head row reads the audited commit's signature against, so the row no
  longer depends on the auditing host's Git configuration; the file's digest is
  recorded with the result. `CommittedTree.signature_status` takes the same file.
- `rigor tier0-audit --sarif-out` writes its result as SARIF 2.1.0 (`gap` an
  error, `check` a warning, `owner` a note, one rule `tier0/<row>` per profile row).
  Rules carry no text of the separately licensed profile unless
  `--sarif-profile-text` asks for it. Findings are anchored on their row's line when
  the audited revision commits the profile, with a fingerprint from the rule and
  path only; `--code-scanning-sarif-out` writes just those anchored findings.
- `rigor tier0-audit` audits one repository against the pinned profile and
  emits a `rigor.tier0.v3` result covering all 133 rows. The GitHub mirror's
  settings and the PyPI state come from a captured `rigor.tier0.snapshot.v1` file,
  so the command makes no network call. The repository's own `v*` tags decide
  whether it is released, owner decision records and an evidence folder of
  sealed SLSA packets enter when named, and the result records the digests of
  those inputs. `rigor_foundry.tier0_audit` holds the composition; a committed
  tree now lists its release tags.
- The release rows of the native `tier0-audit`, which complete its 133 rows.
  `rigor_foundry.tier0_rules_r` evaluates R01–R25 once a repository is published
  or carries a release tag. R02 asks for an SLSA Build L3 signer workflow:
  `rigor_foundry.tier0_slsa_workflows` finds the SLSA generator, or the
  repository's own build-and-attest workflow, called at a full commit id or
  locally, with exact attestation scopes and every action pinned. The row is
  `y` only when a sealed verification packet verifies the repository against
  that workflow. `rigor_foundry.tier0_slsa_packets` reads such packets, with
  every file checked against its `SHA256SUMS`, finds them under group or
  project evidence folders, and judges each transcript segment on its own. A
  committed tree can now read a file at another commit it holds. Ported from
  the ecosystem's reviewed checker and kept AGPL-3.0-or-later.
- The publication and target rows of the native `tier0-audit`.
  `rigor_foundry.tier0_rules_p` evaluates the 14 P rows, P01–P14, which wait for a
  public mirror and then read its captured settings, the committed README and
  `pyproject.toml`. It also evaluates the 7 T rows, T01–T07, which name what later
  stages hold. The README rules check the closing order of the README, the CI and
  documentation badges, and badges that claim conformance without a verifier.
  Ported from the ecosystem's reviewed checker and kept
  AGPL-3.0-or-later, the rows reproduce its offline table for 169 repositories
  (3,549 cells) and its 12 deterministic mirror vectors (252 cells) without a
  difference.
- The core rows of the native `tier0-audit`. `rigor_foundry.tier0_rules_c`
  evaluates the 50 C rows (C01–C50) over a `Tier0View`. C08's API-break gate reads
  the workflows through `rigor_foundry.tier0_workflow_yaml`, a standard-library
  reader of workflow triggers, permissions, jobs, steps and `run:` scripts that
  the later rows share. Both are ported from the ecosystem's reviewed
  checker and stay AGPL-3.0-or-later. They reproduce its offline table cell for
  cell over the 169 repositories of its supply pack: 8,450 cells, no difference.
- `rigor plan-admission` signs the admission of a `plan_changeset.v1` document as
  a DSSE envelope over an in-toto Statement v1 (`plan_admission_predicate.v1`).
  The operator's Ed25519 and ML-DSA-65 gate keys both sign one domain-separated
  90-byte message, and the key identifiers are the full stem of the pair's
  `gotm-key-bundle.v1`. `rigor_foundry.plan_admission` holds the statement,
  encoding and signing.
  - The tests reproduce the agreed interoperability vector byte for byte, and
    verify emitted envelopes from the specification rather than through the
    emitter's helpers.
- `rigor_foundry.jcs` serialises JSON as RFC 8785 bytes over the whole I-JSON value
  domain, numbers included. It refuses what I-JSON excludes. Its loader refuses
  repeated member names and non-JSON constants.
- `rigor_foundry.operator_keys` loads operator-supplied Ed25519 and ML-DSA-65
  private keys with the checks `cra-pack` already applied:
  - a private, single-link, bounded file;
  - the file must not change while it is read;
  - an unencrypted PEM key of the expected kind.

  `cra-pack` now uses this loader.
- The foundation rows of the native `tier0-audit`. `rigor_foundry.tier0_rules_f`
  evaluates the 37 F rows (F01-F38 without the retired F33) over a
  `rigor_foundry.tier0_view.Tier0View`, which `build_view` reads from a committed
  tree and a captured snapshot. Row F19's commit-message hook analysis lives in
  `rigor_foundry.tier0_commit_hooks`. The rules are ported from the ecosystem's
  reviewed checker and reproduce its offline table cell for cell over
  the 169 repositories of its supply pack (6,253 cells, no difference).
  `CommittedTree.signature_status` reports the audited commit's signature for F20.
- RigorFoundry is a hybrid repository in its metadata. The three ported modules
  and their ported tests keep the checker's AGPL-3.0-or-later, by the rights
  holder's decision, listed by exact path in `REUSE.toml` with
  `LICENSES/AGPL-3.0-or-later.txt`. The header guard reads those paths from
  `REUSE.toml` and requires the AGPL header there and the Apache-2.0 header
  everywhere else, and refuses a glob in an AGPL annotation. The package declares
  `Apache-2.0 AND AGPL-3.0-or-later` and ships both texts; `CITATION.cff` and
  `codemeta.json` list both licences, and `.zenodo.json` keeps `apache-2.0`.

- `docs/THREAT_MODEL.md` names RigorFoundry's assets, trust boundaries, the
  control that answers each threat and the residual risks outside the
  boundary, with links to the security and architecture pages that specify
  the controls. It is the threat model that the ecosystem's standard requires.

- The foundation of the native `tier0-audit`. `rigor_foundry.tier0_profile` reads
  the ratified profile from the path the caller names, refuses any bytes whose
  SHA-256 differs from the pinned revision 2026-12-10-v2, and never ships a copy.
  `rigor_foundry.tier0_repository` reads one repository's committed tree at a
  pinned commit, read-only, with an unborn head as an explicit empty state;
  evidence from outside the tree enters only through a captured snapshot.
  `rigor_foundry.tier0_result` holds one repository's cells in schema
  `rigor.tier0.v3` and renders `profile_check.tsv`, `summary.tsv` and
  `gaps.json` in the established parity format.
- A dependency review runs on every pull request to `main`
  (`.github/workflows/dependency-review.yml`, `actions/dependency-review-action` v5.0.1
  pinned by commit). It fails on any newly introduced dependency with a known
  vulnerability of low severity or above, reads only repository contents, and is
  enrolled in the workflow inventory and in the audit's required paths.
- Every workflow job now starts by hardening the runner
  (`step-security/harden-runner` v2.24.0 pinned by commit, egress policy
  `audit`). The pinned release monitors GitHub-hosted Ubuntu, Windows and macOS
  runners alike, so the Windows and macOS jobs and the matrix jobs take the
  same unguarded first step. The action-pin guard now reports any job that does
  not harden its runner first.
- `docs/llms.txt` indexes every documentation page for language models, in the
  llms.txt format, and is published at the site root. `tools/check_llms_txt.py`
  renders it from the `mkdocs.yml` navigation (`--write`), and its pre-commit
  check fails when the committed index no longer matches the navigation.
- `codemeta.json` publishes the software metadata in CodeMeta 2.0, generated
  from `CITATION.cff` with `cffconvert`. The metadata guard
  (`tools/check_metadata.py`) now also checks its version, licence and
  repository against `pyproject.toml`, so the five identity files cannot
  drift apart. `REUSE.toml` licenses it with the other JSON metadata.
- `MAINTAINERS.md` names the maintainer and points to the governance,
  security, support and contribution documents.
- `REUSE.toml` states the repository licence, Apache-2.0, as a decision of the
  rights holder (2026-12-07), and cites that decision by the SHA-256 digest of
  its sealed record. The repository is hybrid: a module under another licence
  is annotated by path in `REUSE.toml`, with the reason for that licence.

- `tests/test_owner_mark_licences.py` pins the licence of every owner brand
  mark as REUSE itself resolves it. Each kit file and logo must resolve to
  exactly `LicenseRef-Owner-Supplied-Emblem`, and the kit must match its
  `SHA256SUMS`, with no unlisted file. Before, a path dropped from the
  owner-mark override in `REUSE.toml` still passed `reuse lint`, because the
  file fell back to the `docs/assets/*` licence. The module needs the REUSE
  library, which only `requirements/ci.txt` installs, so the exhaustive
  shards do not collect it (`tests/conftest.py`). The quality job runs it
  after `reuse lint` and type-checks it with the rest of `tests`.
  `tests/test_owner_mark_licence_lane.py`, which the shards do collect, fails
  if that quality step disappears or `conftest.py` ignores any other file.
- Lockfile integrity checks compare tracked local npm tarballs against the
  strongest declared SRI algorithm. The comparison covers npm lockfile
  versions 1, 2 and 3, including shrinkwrap, and reports mismatches as SC013.

- Audit report schema `1.4` adds `related_anchors`: a second exact blob span for
  a candidate, with its role, bound by the report digest. A Go version that
  `go.mod` requires and `go.sum` does not list now carries the requiring line as
  a `requirement` anchor, and one a `go.work` replacement names carries that
  `replace` directive as a `replacement` anchor. SARIF exports it as
  `relatedLocations` with a `rigorFoundry/relatedAnchors` property, the GitHub
  profile counts it against the 1,000 locations of a result, and the Markdown
  report lists it. Candidates and their identifiers do not change, nor does any
  record that embeds a candidate. `report-diff` still reads historical `1.3`
  reports, now named `audit-report-legacy` in the stable contract.

- Lockfile integrity rules read PEP 751 `pylock.toml` and `pylock.<name>.toml`
  (rule pack `rigor-foundry/1.31.0`), the ninth kind, `lock-version` `"1.0"`.
  - **Each package** is classified by its one source; two sources are refused.
    `sdist` and `wheels` pin only when every file has an accepted hash, an
    `archive` by its hashes with its `path` deciding, a `directory` as local,
    and `vcs` by a full `commit-id`, even when its URL carries a fragment.
  - **A hostile file is refused, not fatal.** A URL that `urllib` cannot
    split, a hash name that is not printable ASCII without whitespace, or a
    header that cannot be placed refuses the file `unparseable`, and the scan
    goes on. A VCS source in any lockfile whose URL `urllib` cannot split is
    refused the same way instead of ending the audit.
  - **Headers count in every TOML spelling** of `packages`: quoted, literal
    and escaped.
  - **A `file:` archive URL alone,** which pip writes for a local file, names
    one machine's path and is `path-escape`.
  - **For this kind only,** the standard's `sha3_*`, `blake2b` and `blake2s`
    hashes are accepted beside SHA-2. md5 and sha1 are weak anywhere.
  - **The origin** is the `index` host, else the file's host, with a differing
    file host noted.
  - **File contents are not read,** so a well-formed hash that does not match
    its file reads as pinned. Pipenv 2026.12.1 writes such hashes for local
    files, and the docs state the limit.
  - **The fixtures** come from pip, uv, PDM and Pipenv, including Git sources
    from a loopback daemon.

- Lockfile integrity rules match Cargo's sourceless lockfile entries to the
  tracked manifests (rule pack `rigor-foundry/1.30.0`). The `Cargo.toml` beside
  a `Cargo.lock` is read as its workspace root, as Cargo reads it.
  - **What is read:** members (globs over tracked directories, with `exclude`);
    every path dependency, followed transitively, including inherited,
    renamed and `[target.*]` forms; `[patch]` and `[replace]` paths; and
    `[patch]` from a tracked `.cargo/config.toml`.
  - **A match** is `local` with its `path`, and its `member` flag. A candidate
    outside the repository is `path-escape`. Two crates with one name and
    version are noted `path_ambiguous`, with no finding.
  - **An entry no manifest explains** is `missing-digest`, noted
    `path_unmatched`, because Cargo `--locked` refuses it. When a manifest
    cannot be read, entries stay unverified.
  - **A member's own `Cargo.lock`,** which Cargo does not read, records the new
    provisional `ignored_lockfile_of` with the root lockfile.
  - **The fixtures** are a workspace that Cargo 1.83.0 and 1.100.0 locked
    identically, with Cargo's own verdicts.

- Lockfile integrity rules read Go workspaces (rule pack
  `rigor-foundry/1.29.0`). A tracked `go.work.sum` is read with the `go.work`
  beside it and the `go.sum` of every member it uses.
  - **Each module version** in `go.work.sum` is classified from the union of its
    lines across all these files, because Go checks every one of them. A line
    taken from a member is noted `also_in`.
  - **Required:** the targets of `go.work`'s module replacements, with or
    without a version on the left. One without both lines is missing its
    digest, noted with the `go.work` line.
  - **Refused:**
    - two files that disagree on one hash, as `conflicting-entries`. The new
      provisional `refusal_detail` names both files, and SC003's evidence ends
      with it;
    - a `go.work` that Go refuses, or none, as `unparseable`;
    - an untracked or non-text workspace file, or a member outside the
      repository, as `unreadable`.
  - **Not read:** no minimal version selection is run, and `GOWORK`, `GOFLAGS`
    and `GONOSUMDB` are environment.
  - **The fixtures** are a workspace written by Go 1.22.2 and 1.27.4, and a
    `go get` case.

- `SC011-lockfile-manifest-drift` (rule pack `rigor-foundry/1.28.0`) compares
  the manifest hash that a Poetry or Pipenv lockfile records with the tracked
  `pyproject.toml` or `Pipfile` beside it. Each tool's own hash is mirrored as
  its releases compute it.
  - **Poetry** is judged by the forms of the writer that line 1 names, ordered
    as PEP 440 orders versions, together with Poetry 2.5.2's fallback for older
    writers.
  - **Pipenv** accepts either of its two current forms, because the lockfile
    names no writer and each current release calls the other's fresh lock
    stale.
  - **Not drift:** a missing, untracked, non-text or unparseable manifest, and a
    Poetry writer newer than 2.5.2 whose hash does not match. Each is recorded
    as the file's `manifest_check` state, and none raises SC011.
  - **Drift:** a lockfile without its hash.
  - **The report** gains `manifest_check` on every file and `manifest_states` in
    its summary.
  - **The fixtures** are 34 real cases from three Poetry and three Pipenv
    releases, each with the tool's own verdict.

- Lockfile integrity rules read Pipenv lockfiles (rule pack
  `rigor-foundry/1.27.0`), `pipfile-spec` 6 as Pipenv 2020.11 to 2026.12 wrote
  them into the test fixtures, every category included, each entry keyed by
  its category and name. An exact version pins through its hashes, and every
  listed hash must be accepted, because pip accepts a file that matches any of
  them; its `index` must name a source the lockfile records. A URL pins through
  its hashes, and Pipenv 2026.12.1, which writes none for it, leaves it missing
  its digest. Git entries pin by a full-commit ref, and file and path entries
  are local. The Pipfile hash is recorded in `manifest_hash`. Every lockfile
  kind the rules recognise is now classified.

- Lockfile integrity rules read Poetry lockfiles (rule pack
  `rigor-foundry/1.26.0`), `lock-version` 2.0 and 2.1 as Poetry 1.3 to 2.5
  wrote them into the test fixtures; an older `lock-version` is refused as
  `unsupported-lock-version`. A package pins through the hashes of its files,
  and every file must carry an accepted hash. Index packages must name a source
  the tracked `pyproject.toml` declares, at its URL, and a PyPI package is an
  origin mismatch when that declaration deactivates PyPI for the Poetry
  generation that wrote the lockfile. Git packages pin by their resolved
  commit, and file and directory packages are local. Poetry's `content-hash` is
  recorded in the new `manifest_hash` field, as a drift signal only.

- Lockfile integrity rules read Go lockfiles (rule pack
  `rigor-foundry/1.25.0`): each `go.sum` is read with the `go.mod` beside it,
  as Go 1.16 to 1.27 wrote them into the test fixtures. A module version with
  its `h1:` and `/go.mod` lines is pinned, by a digest of the module's file
  tree, recorded under the new `digest_scope` value `module-tree`; one with only
  its `/go.mod` line is in the graph only, unless `go.mod` requires it. A
  required version without both lines is missing its digest; with no line at
  all it stands at line 1 and its evidence names the `go.mod` line. Local
  `replace` directories are local, module replacements take their target's
  class, and excluded versions are noted. Lines Go drops are counted in the new
  `dropped_lines` field, and two different hashes or replacements for one
  module version are refused as conflicting.

- Lockfile integrity rules read Cargo lockfiles (rule pack
  `rigor-foundry/1.24.0`), formats v1 to v4 as Cargo 1.40 to 1.100 wrote them
  into the test fixtures. Registry packages pin by the sha256 Cargo verifies,
  with the index they name as their origin; crates.io's two source IDs read as
  `crates.io`, and any other index is noted as an alternate registry. Git
  packages pin by the locked commit and record the reference an update would
  follow. Path packages are local, noted as checkable only against the
  manifest. A package replaced through `[replace]` is recorded as in the graph
  only, and unused patches are counted. A file in which Cargo would drop every
  checksum, as a bad merge, is refused.

- Lockfile integrity rules read pnpm lockfiles (rule pack
  `rigor-foundry/1.23.0`), for the `lockfileVersion` values that pnpm 8 to 12
  wrote into the test fixtures, including the two-document form that pnpm 11
  and later write for configuration dependencies and the pinned package
  manager. Registry packages, tarball URLs, GitHub archives, Git clones, local
  folders and tarballs, workspace links and patches are each classified as
  pnpm reads them. A GitHub archive pins only by its integrity, which pnpm
  exempts. The origin comes from the `.npmrc` and `pnpm-workspace.yaml` beside
  the lockfile, and is unknown where the two disagree. A git-branch lockfile is
  reported, not skipped.

- Lockfile integrity rules read Yarn 2+ lockfiles (rule pack
  `rigor-foundry/1.22.0`), for the `__metadata` versions that Yarn 3 and Yarn 4
  wrote into the test fixtures. A checksum covers Yarn's cache archive, and one
  whose cache key is not the lockfile's own is reported as malformed, because
  Yarn would not verify it. Git clones pin by commit; GitHub archives pin only
  by checksum. Local and patch paths are resolved from the workspace that
  declared them, as Yarn resolves them. `npm:` origins come from the registry the tracked `.yarnrc.yml`
  files declare, and a `checksumBehavior` that accepts mismatches is recorded on
  the result. Entries now carry named evidence notes (an alias, a digest
  problem, a patch source), and the report states that installer configuration
  is evaluated by a separate rule.

- Lockfile integrity rules read Yarn 1 lockfiles (rule pack
  `rigor-foundry/1.21.0`) with a strict reader of Yarn 1's own syntax. A Git
  clone at a full commit is commit-pinned. A GitHub archive is a plain tarball
  that neither Git nor Yarn verifies, so without a digest it is reported as
  missing one, and the commit it names is recorded as `archive_commit`. Origins
  are compared with the registry a tracked `.npmrc` or `.yarnrc` declares, in
  Yarn's own order. Lockfile candidates now carry the entry's origin host in
  their evidence, and a byte-order mark in `yarn.lock` is refused as
  unparseable.

- Lockfile integrity rules (rule pack `rigor-foundry/1.20.0`) classify every
  entry of every tracked npm lockfile (`lockfileVersion` 1, 2 and 3) by how its
  content is pinned: by an artifact digest, a full commit, or a path inside the
  repository, or not at all. Missing, weak and malformed digests, floating VCS
  references, origins that differ from the registry the repository declares,
  undeclarable origins, path escapes and unknown forms become supply-chain
  candidates `SC004` to `SC010` and `SC012`. A lockfile that cannot be read, or
  whose kind has no rules yet, is refused by name as `SC003` and never looks
  clean. The provisional `rigor lockfile-integrity` command prints the
  digest-bound `rigor.lockfile-integrity-report.v1` with one verdict per entry.
  The new rules are in maturity probation.

- Give every SARIF rule a full description, plain-text and Markdown help and a
  per-rule help link, all from the fixed rationale and verification guidance
  each detector already attaches to its candidates. A generated rule catalogue
  page documents all registered rules, and SARIF runs carry a RigorFoundry rule
  category taxonomy that every rule relates to as a subset.

- A `Code scanning` workflow uploads the repository's own audit to GitHub code
  scanning on every push to `main`, through the GitHub code-scanning profile in
  category `rigor-foundry`. It refuses an upload from a checkout that is not the
  commit the report describes.

- `rigor import-sarif` imports one SARIF 2.1.0 file from a declared CodeQL,
  Semgrep or Trivy producer into a separate `rigor.import-report.v1` report. The
  import is bound to one commit and enforces whole-file limits. Each result
  becomes an `unreviewed` candidate anchored to a clean tracked blob, an
  observation, or a skip with its reason. Imported rules live in their own
  `ext:<producer>:` namespace. The audit report, the rule registry and the SARIF
  export are unchanged. The command is provisional.

- `rigor import-sarif --execute semgrep-local-sarif-import-v1` runs an
  import-only Semgrep profile on the checkout's tracked content and imports its
  SARIF as `executed`. The run is the Semgrep JSON profile's run with one more
  output, whose sandbox waits until every file the tool writes is bounded to the
  SARIF limit plus one byte. A binding record ties the SARIF to
  that run; it requires the run to be complete and to have scanned the
  anchoring content, its output and version to be exact, and the SARIF and JSON
  findings to agree, and it names the bounded launch. It needs Linux memory files
  with seals, and is refused as `channel-unavailable` where they are missing.
  `rigor verify-import` checks a report against its binding. Both commands are
  provisional.

- SARIF runs carry a CWE taxonomy pinned to CWE List 5.0. 23 rules relate to
  one CWE entry each, with kind `relevant` and never `equal`: the rule marks a
  surface related to the weakness and does not prove it. Each mapping is a
  reviewed entry with a one-sentence justification, which the rule catalogue
  shows. An unreviewed, duplicated or uncited mapping is refused, and an unmapped
  rule claims no CWE.

- Provisional `rigor scan-revision --root PATH FULL_COMMIT_ID` and
  `scan_repository(revision=...)` scan the tracked bytes of an exact local SHA-1
  or SHA-256 commit in an isolated detached checkout. Declared ignored-file
  evidence is reported as unavailable for that revision after its paths are
  checked as untracked and ignored.

- `rigor scan-provenance` records PyPI Publish and SLSA attestations and named
  Scorecard checks alongside the static audit report. The optional verifier
  uses independently pinned local trust material and distribution hashes.

- Closed candidate operation and extractor catalogues bind the exact atomic
  and seven-part native descriptors under complete v3 headers and read budgets.
  Metadata parsing remains separate from installed extraction and execution.

- Bounded policy hold declarations retain exact typed subjects, affected rules
  and evidence identities without granting clearance or policy admission.

- Complete signed pack and profile source bindings retain explicit child formats,
  original numeric controls and whole-corpus component coverage through held
  source/native/current-signature checks and closing generation validation.

- Complete corpus envelopes bind full source/component arrays, separate native
  statement provenance and both real signature roles. Held verification repeats
  actual source, issuer-selection, lifecycle and generation checks at closure.

- Typed v3 Ed25519 signatures separate five role domains, bind the owning body
  version and exact selected lifecycle policies, and refuse cross-version replay.
  Signature authenticity remains separate from body and source-corpus admission.

- Source compilation joins complete original retained byte cohorts to exact
  rule, decision and component targets, preserving full legacy pack membership
  and closing source checks before returning a source candidate.

- Deterministic complete source documents preserve original source/component
  arrays, explicit compiler identity and composite legacy binding order under
  whole-document bounds. Structural parsing does not accept source semantics.

- Complete declared rule dependency and supersession graphs reject unresolved,
  unrelated or cyclic relations under aggregate allocation limits, while
  retaining historical rows and separate installed-owner semantic acceptance.

- Selected assessment declarations bind exact control generations and independent
  signed-review bodies. Fixed readers preserve headerless original evidence and
  complete original attestations; supporting records cannot become atomic
  enforcement components through their target registration.

- Complete quality projection rows preserve original numeric and qualitative
  control obligations separately, with exact owning bindings and bounded
  complete selected-control enumeration. Standalone original evidence contracts
  and semantic decisions resolve through their actual fixed owning parsers.

- Shared original evidence and signed-review predicates preserve legacy numeric
  freshness, exact adapter binding and independent review requirements through
  the existing per-control assessment API.

- Provisional qualitative freshness proofs and evidence references bind exact
  artifact, source, configuration, toolchain and cohort identities before their
  included proofs. Complete invalidator states and original owner metadata
  remain explicit; structural parsing does not authenticate freshness or results.

- Exact legacy control bindings and a fixed component target resolver retain
  complete original signed packs, numeric control obligations and source
  decision identities under aggregate parser limits.

- Provisional qualitative evidence and rule-bound controls retain explicit
  review roles, source obligations and exact adapter, freshness and reviewer
  identity-policy references. Original numeric evidence and remediation
  contracts remain unchanged; structural binding grants no gate approval.

- Provisional explicit rule scopes, source-bound semantic decisions and atomic
  rules retain exact statement bytes and original component identities under
  bounded parsing, without inferring semantic acceptance or runtime admission.

- Retained source universes preserve original capture, native-pin and discovery
  receipt identities, every held/excluded source, and complete region/span
  accounting over actual held bytes through a fixed source producer.

- Source-bound task contexts join original task, registry and complete inventory
  facts with declared events and optional original remediation records, while
  retaining separate initiating and claim authority checks.

- Complete maintained surface inventories and source-derived fact contexts
  retain independent before/current identities and verify actual fixed owners
  before and after three-valued condition evaluation.

- Explicit retained inventory baselines and repository-state observations bind
  every declared Git and directory root, original before-images, current index
  stages and file/topology changes. Fixed source parsing preserves directory
  history without inferring generator provenance or runtime admission.

- GitHub Actions workflow and composite-action candidates cover immutable action
  references, direct untrusted run interpolation and target-event PR checkout.
  Bounded event parsing preserves exact source anchors and reports incomplete
  owners explicitly. The new 1.19.0 rules remain in maturity probation.

- Provisional signed v2 semantic acceptance, complete effective-profile lock
  and selected-chain/semantics host leases. They recheck real reviewer
  signatures, exact source spans, selected discovery budgets, native human
  owner ratification and the full signed projection. Reviewer enrolment
  agreement and identity uniqueness both ignore case. The interim registry
  resolver refuses profiled layouts instead of guessing fixed paths.
- Closed first-operation metadata and bounded atomic-replacement invocation
  extraction, with real Linux no-follow descriptor admission and exact
  declaration comparisons. These APIs grant no execution authority, install
  no handler and preserve current v1 wires and stable CLI behaviour.

- A provisional clause-semantics binding API verifies complete selected clause
  references, current signature roles, active project registry and fixed mapping
  pins. It refuses supersession cycles and edges to vetoes or constraints.
  Preconditions require an exact retained native owner-confirmation dependency
  with explicit human origin and main-chain messages; older records without
  origin and unsupported bookkeeping lineage refuse. All resulting proofs remain integrity-only and grant no effect admission.

- A canonical clause-semantics body can be verified with separate author and
  reviewer signatures, current key lifecycles and digest-bound semantic
  identities. Rule-chain role construction requires an explicit semantic-author
  policy alongside the reviewer policy; existing v1 key records and the three
  existing object signature formats retain their fields and digests.
  Existing v1 semantic-reviewer role records must be reissued with identities,
  and their changed policy digest must be updated in the host selection.
- A read-only v2 rule-chain candidate API joins host-selected discovery and
  native-source evidence, a signed semantic-review dependency, retained pack
  bytes, typed pack signatures and a signed project selection. Its result is
  expressly non-admissible for Guard effects; no effective lock or dispatch
  authority is installed.
- Refresh hash-locked development/build tools and immutable maintenance,
  provenance, release and Scorecard actions.

- Dedicated signed dispatch permits bind the exact operation payload and complete
  instruction policy, with current issuer validity, expiry and revocation checked
  after host custody revalidation and before the registered handler.
- Scoped instruction resolution and opt-in host-bound dispatch join exact effects,
  issuer precedence, explicit overrides and current adapter/route evidence before
  invoking a registered operation. Host authentication and custody remain required;
  no existing CLI, remediation authority or quality-profile semantics change.
- Opt-in campaign creation inside a trusted host admission lease, before storage
  preparation or repository scanning. The existing local API remains unchanged;
  the boundary does not authenticate providers or activate ecosystem policy.
- A signed campaign admission provider verifies exact-request Ed25519 permits,
  current issuer validity and permit revocation inside a fresh trusted host lease.
  It does not supply runtime capability evidence or activate the CLI gate.
