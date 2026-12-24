# Changelog

All notable changes to RigorFoundry are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `rigor tier0-audit` takes a row out as `n/a` by owner decision. The record named with
  `--decision-record` has to list the row for the repository in a line of a fixed form,
  and the repository's `GOVERNANCE.md` has to cite the record's digest. The result names
  the record.
- `rigor tier0-audit --baseline FILE` compares the run with an earlier result of the same
  repository and exits 1 when a met row is lost or not measured, or when the number of
  open rows rose. It names every changed row and says which stage started. The result
  has the new schema `rigor.tier0.v2` with the digest of the audit rules, what started
  the core rows and the languages of the source. Results of the first schema can still
  be the baseline.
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
  installed again; see [Record folders](docs/record-folders.md).
- `python -m tools.preflight` runs every static check of the hosted quality job, read
  from its workflow. Six of them ran only after the push before, among them the workflow
  guard and the format check. A hosted command without a decision stops the preflight.
- `rigor release-stage` stages the six release files, as `python -m
  rigor_foundry.addendum_g` does, without Python's warning about an imported module.
- `rigor release-export` writes the input of `rigor release-stage`
  from the audit result, the profile lock, the captured settings and CI jobs, and a
  committed claims file. The claims file cannot state a status: each one follows from the
  audit, the standards profile and the newest push run of the commit.
  The lock has to hold the repository facts that the audit used.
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
  its input is named, in CI, in the local preflight and before a commit.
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
- `python -m tools.check_shell_and_containers` (`make lint-shell`) covers Tier 0 v2
  rows F22 and F23 with ShellCheck 0.12.0 and Hadolint 2.17.0.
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

- `SECURITY-INSIGHTS.yml` (OpenSSF Security Insights 2.2.0) covers Tier 0 v2 row F28,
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

- A pydoclint docstring consistency budget covers Tier 0 v2 row C23.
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
  qualifying reusable-workflow pattern, a variant awaiting an equivalence decision
  or unclassified. It never completes yet, and none of its records has a pinned
  digest.

- `rigor standards-audit` reports a `headers` block: the copyright years of the
  commit's headers under the Tier 0 profile's year policy, against a base selected
  only by a release-base record (`--release-base`, `rigor.standards.release-base.v1`)
  or a pull-request base record (`--pr-base`, `rigor.standards.pr-base.v1`) for the
  exact repository and commit, never by a tag. A file changed since the base, and
  the sidecar of one, must end its `© Concepts 1996–` and `© Code 2020–` lines in
  the UTC year of the audit's instant; any other file in 2026 or later. Without an
  admitted base the block is unassessed, and a record is authoritative only when
  pinned. Headers are read from the committed bytes whatever attributes say, and
  a repository with local grafts leaves its base unverifiable.

- `rigor standards-audit` reports a `publication` block: whether the repository's
  standards may be published, computed from RIGOR's own Tier 0 rows, applicability,
  claims and contradictions, with an owner's publication decision
  (`--publication-decision`, `rigor.standards.publication-decision.v1`) for
  applicability sign-off, each `n/a` row, the regulatory determination and the
  inventories of owner decisions and triage, every open item of which blocks. The
  decision binds the exact commit, Tier 0 profile, repository profile and sets, and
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

- `rigor standards-audit` takes the table of each standard's required Tier 0 rows,
  framework standards and badge levels from a pinned evidence map maintained
  outside RIGOR (`--evidence-map`, `rigor.standards-evidence-map.v1`) instead of
  carrying it. Outside a dry run the Tier 0 profile must be the pinned one as well,
  and the refusal names every input that is not; the Tier 0 result must name the
  audited tree's subject, and its digest is recorded. A test or report digest stays
  unresolved even when the claim also cites Tier 0 rows, artefacts on the checker
  route stay open until RIGOR ties a row's files to the standard, and every claim
  of an unbound profile says so. `CommittedTree.blob` reads names literally.
- `rigor standards-audit` checks the standards a repository claims. It now computes
  the commit's Tier 0 result in the same run, with the `tier0-audit` inputs, and
  embeds it; the supplied `--tier0-result` is gone. A standards profile read from
  the commit (`--standards-profile-path`) binds its claims to it; one read from a
  file (`--standards-profile`) does not. Promoted claims are checked: the mapped
  Tier 0 rows cited and `y`, each artefact a regular file at the commit with its
  digest, the evidence digest that artefact's or the RFC 8785 digest of all of
  them in order, no evidence digest serving two claims, a practice mapping
  (`--practice-mapping`, provisional `rigor.practice-mapping.v1`) for framework
  standards and a badge level for OpenSSF. A bound claim shown false is `gap`;
  evidence that cannot be verified yet stays `check`, and every reason carries a
  code. `CommittedTree.blob` reads a regular file's exact bytes at the commit and
  refuses links, submodules, directories and path aliases.
- `rigor standards-audit` audits one repository commit against the StandardPacks
  of the pinned standards registry and emits a `rigor.standards.v1` result joined
  to the commit's `rigor.tier0.v2` result. RIGOR recomputes each pack's source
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
- `rigor tier0-audit --sarif-out` writes the Tier 0 result as SARIF 2.1.0 (`gap` an
  error, `check` a warning, `owner` a note, one rule `tier0/<row>` per profile row).
  Rules carry no text of the separately licensed profile unless
  `--sarif-profile-text` asks for it. Findings are anchored on their row's line when
  the audited revision commits the profile, with a fingerprint from the rule and
  path only; `--code-scanning-sarif-out` writes just those anchored findings.
- `rigor tier0-audit` audits one repository against the pinned Tier 0 v2 profile and
  emits a `rigor.tier0.v2` result covering all 133 rows. The GitHub mirror's
  settings and the PyPI state come from a captured `rigor.tier0.snapshot.v1` file,
  so the command makes no network call. The repository's own `v*` tags decide
  whether it is released, owner decision records and an evidence folder of
  sealed SLSA packets enter when named, and the result records the digests of
  those inputs. `rigor_foundry.tier0_audit` holds the composition; a committed
  tree now lists its release tags.
- The release rows of the native Tier 0 v2 audit, which complete its 133 rows.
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
  the ecosystem's reviewed Tier 0 v2 checker and kept AGPL-3.0-or-later.
- The publication and target rows of the native Tier 0 v2 audit.
  `rigor_foundry.tier0_rules_p` evaluates the 14 P rows, P01–P14, which wait for a
  public mirror and then read its captured settings, the committed README and
  `pyproject.toml`. It also evaluates the 7 T rows, T01–T07, which name what later
  stages hold. The README rules check the closing order of the README, the CI and
  documentation badges, and badges that claim conformance without a verifier.
  Ported from the ecosystem's reviewed Tier 0 v2 checker and kept
  AGPL-3.0-or-later, the rows reproduce its offline table for 169 repositories
  (3,549 cells) and its 12 deterministic mirror vectors (252 cells) without a
  difference.
- The core rows of the native Tier 0 v2 audit. `rigor_foundry.tier0_rules_c`
  evaluates the 50 C rows (C01–C50) over a `Tier0View`. C08's API-break gate reads
  the workflows through `rigor_foundry.tier0_workflow_yaml`, a standard-library
  reader of workflow triggers, permissions, jobs, steps and `run:` scripts that
  the later rows share. Both are ported from the ecosystem's reviewed Tier 0 v2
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
- The foundation rows of the native Tier 0 v2 audit. `rigor_foundry.tier0_rules_f`
  evaluates the 37 F rows (F01-F38 without the retired F33) over a
  `rigor_foundry.tier0_view.Tier0View`, which `build_view` reads from a committed
  tree and a captured snapshot. Row F19's commit-message hook analysis lives in
  `rigor_foundry.tier0_commit_hooks`. The rules are ported from the ecosystem's
  reviewed Tier 0 v2 checker and reproduce its offline table cell for cell over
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
  the controls. It is the threat model the Tier 0 v2 standard requires.

- The foundation of the native Tier 0 v2 audit. `rigor_foundry.tier0_profile` reads
  the ratified profile from the path the caller names, refuses any bytes whose
  SHA-256 differs from the pinned revision 2026-12-10-v2, and never ships a copy.
  `rigor_foundry.tier0_repository` reads one repository's committed tree at a
  pinned commit, read-only, with an unborn head as an explicit empty state;
  evidence from outside the tree enters only through a captured snapshot.
  `rigor_foundry.tier0_result` holds one repository's cells in schema
  `rigor.tier0.v2` and renders `profile_check.tsv`, `summary.tsv` and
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

### Fixed

- A list or an object where a document names its schema version, state, decision or
  similar choice is refused like any other unknown value. The readers of the audit
  policy, the profile lock, the project registry, the release records and six other
  documents ended with an unauthored `TypeError` instead.
- The `tier0-audit` row about the commit-message hook joins a folded `entry: >` as YAML does.
  A command that only names the checking script on a line of its own counted as one that
  runs it. The readers of hooks and of workflows now share one module for YAML lines.
- `make editor-check` and `make editor-coverage` start `rigor` and `python` from the
  environment of `$(PYTHON)`. An older installation elsewhere on `PATH` could answer the
  editor tests and stop a push. An environment without `rigor` is refused.
- A clause scope over the coordination records of a project or a group is refused when
  the root does not have the folders that its resolver names. A veto over folders that
  had moved forbade nothing, without a word.
- The `tier0-audit` rows about the hosted runs follow what a workflow runs through Make:
  the recipe of each named target, its prerequisites, the targets a recipe calls itself
  and the files that the Makefile includes by name. A workflow that only says `make ci`
  met none of them before.
- The task, registry and inventory owners run on a Python that is one large file, such
  as those that uv installs. They read the interpreter under the 8 MiB limit of a policy
  source and refused it. It is now hashed in pieces, up to 256 MiB, and the identity of
  an implementation stays the same.
- `tier0-audit` row C39 counts a hosted run that chooses the lowest Rust version declared
  in `Cargo.toml`, such as `cargo +1.85.0 test`. It asked for the word `msrv` or
  `rust-version` in the workflow.
- `tier0-audit` rows C19, C24 and C25 ask that something runs or configures deptry,
  Vulture or Pyright. An entry in a list of dependencies, a lock file or a sentence that
  names the program no longer counts.
- `rigor_foundry.addendum_g` accepts the official names of standards, such as
  `ISO/IEC 29110`. A slash, comma, colon, ampersand or number sign was refused, and so
  was a name of more than 96 characters.
- `rigor_foundry.addendum_g` shows no proof for a planned claim. The tables linked a file as
  its proof, and the input had to name one. It now refuses a path or digest on such a row.
- `rigor_foundry.addendum_g` accepts a project under several licences, such as
  `Apache-2.0 AND AGPL-3.0-or-later`, when `REUSE.toml` declares each of them. It
  refused this repository's own licence.
- `rigor_foundry.addendum_g` reads a practice's `openssf` and `ssdf` as the standards
  registry writes them: `ids` with any number of identifiers, or `no_counterpart`
  with the reason that there is none. It took exactly one identifier of each and
  accepted a task of NIST SP 800-218 only as `PW8.2`, not as the source's `PW.8.2`.
  The earlier plain strings are refused.
- `tier0-audit` rows F36 and F38 count the official `reuse` hook of `pre-commit`, whose
  configuration does not hold the words `reuse lint`. The command is the one the hook
  runs, with the configuration's own `entry`, `args` and `stages`.
- The version call of a native audit profile may take as long as the policy's
  `timeout_seconds`. It ended after 30 seconds, so a scan on a busy host could be
  reported as `version-unavailable` although the policy allowed more time.
- A busy host no longer ends short helper calls. Each query that identifies the sandbox
  ended after five seconds, the sandbox probe of `rigor doctor` as well, and a Git
  command after 30. Each may now take 300 seconds; for a sandbox query the policy's
  `timeout_seconds` counts when it is longer.
- The output check of the consumer Action gave each Git call ten seconds, so a busy
  runner could end the Action before the scan. This check and the other tools here now
  have the same 300 seconds for each command that they call.
- A failed transfer of a pinned tool no longer ends a hosted run at the first attempt.
  - The installers share `tools/pinned_download.py`: five attempts with growing waits
    for connection failures, bodies that end early and server errors. A client error,
    another host and a wrong size stay final.
  - They also repeat an answer with status 429 and keep the wait that `Retry-After` asks
    for, up to the asset's time limit.
  - The publication fetches the assets that it compares before signing in the same way,
    with `python -m tools.compare_release_assets`. One broken transfer ended it before.
  - Every curl call of the workflows and actions repeats a failed transfer and has time
    limits. `python -m tools.check_action_pins` refuses a call without them.
- `rigor tier0-audit` reads every file in time that grows with its length. A file of a few
  hundred kilobytes that repeats one opening, such as `![` or `&`, could stop the audit of
  a foreign repository.
  - A Python command ends with its line, unless a backslash continues it. A script on the
    next line of a `run: |` block is no longer taken for its argument.
  - A folded `run: >` block is read as the one line it is.
  - The options of `uv run` and `poetry run` may stand before the interpreter. Python that
    another command starts, such as `docker run`, does not count.
- The profile `osv-lockfile-offline-json-v1` finds its database with OSV-Scanner 2.5.1 and
  later. Release 2.5 renamed the cache folder `osv-scanner` to `osv-scalibr`, and the scan
  ended as `partial` with `scan-errors`. Both layouts are read, the new one first.
- `rigor tier0-audit` starts row R17, the scan of container images, for any workflow that
  pushes an image, and no longer for `.clusterfuzzlite/Dockerfile` alone. That image lives
  for one CI job.
- `rigor tier0-audit` no longer accepts words that only look like a tool. A row that
  was `y` by accident is now `gap`, `check` or `owner`, so compare results of the same
  version only.
  - Remarks and Markdown pages under `.github/` are no evidence. Licence headers had
    satisfied the SBOM part of F07 and, with the word "copyright", row C25.
  - Versions are read whole. `3.13.16` is not CPython 3.16 (C27), and `0.13.15` is not
    CPython 3.15 (F31).
  - Similar words no longer count in F04, F05, F15, F22, C02, C05, C06, C15, C17, C29,
    C33, C35, R14, R18 and R22. Examples are `zip(..., strict=True)`,
    `actionlint -shellcheck=`, a compiler's `-Werror`, `typing.TypeGuard` and the VEX
    instruction encoding.
  - A hint is not the practice. C05 is `check` where only test files are named after a
    mutation, C26 where a workflow names the ARM64 architecture without such a runner,
    and C49 where the text does not name CODATA 2022.
  - C29 asks for the `error` action on every warning. A filter for one class, such as
    `error::DeprecationWarning`, no longer satisfies it.
  - C50 asks for a named uncertainty field in a benchmark folder. The word in prose, or
    the digits 21031 inside a number, no longer satisfy it.
  - More forms of the same evidence count: a step such as `make sbom` (F07), an own tool
    named after mutants (C05), `filterwarnings` in `pytest.ini` or not first in its list
    (C29), and sanitisers in a YAML list (C35).
- The guidance of the public API manifest rule writes `__all__` as code. The rule
  catalogue and the SARIF help showed it as bold text without its underscores.
- The repository audit accepts one exact `.venv` link, to the environment that a
  project group's checkouts share. The checkout must be in the group's `repositories`
  directory, and the target must be a real directory of the auditing user that neither
  its group nor others can write. Every other link stays refused. Git now ignores a
  `.venv` link as it ignores the directory.
- The audit's row F20 for signed commits requires a trusted signature. It holds
  only when the mirror requires signatures and Git reports `G` for the audited
  commit against the snapshot's pinned allowed-signers file. Before, any status
  except a missing signature passed, including an unknown key (`U`, as for an
  empty list), a bad signature (`B`) and one that could not be checked (`E`).
  Without a pinned file the row is a gap, so it never depends on the auditing
  host's Git configuration. This deliberately diverges from the reference
  checker the F rows are ported from. Its offline table is unchanged, because
  F20 needs the remote signature requirement, which the offline table does not
  capture.
- The `rigor_gate` key epoch is an exact integer from 1 to 2^53 − 1. Before, a
  float such as `1.0` was accepted and written into the bundle and its stem,
  and `2**53` was accepted at construction and failed only when the bundle was
  canonicalised. Core and ORDINANTIA refuse both, so `plan-admission` now
  refuses them at once.
- The repository audit admits the hybrid licence's terms where the licence is
  declared. The modules `REUSE.toml` declares AGPL-3.0-or-later carry that
  identifier and the commercial-licence line of their header. The licence
  declarations, the guards that check the hybrid split and their tests, and the
  tests of the audit's foundation rows may name the identifier. Both terms stay forbidden
  everywhere else. The audit had refused them since the hybrid machinery landed.
- The repository audit also admits the licence identifier in the packaging
  contract test, which holds the published hybrid expression.
- The native Windows jobs extract the verified uv archive with Windows' own
  `tar.exe`. The hosted `windows-2025` image stopped shipping `unzip`, so the
  provisioning step ended with "command not found" before any test ran.
- Editor artifact verification preserves the checkout-mismatch diagnostic when a
  local fixture inherits hosted run metadata. The shared identity guard still
  requires the invoking revision to equal the actual checkout.

- Editor process coverage now checks repeated failure reports with real child
  handles. First-failure recording and native cleanup share a maintained state
  owner, preserving the original refusal before cleanup can report another error.

- Editor verification exercises real failed commands, conflicting artifact files and
  incomplete host proofs. Shared launch configuration preserves local defaults and
  explicit overrides, and the installed native build keeps process failures fatal.

- The Windows editor validation test required the private report's DACL to name the
  owner by numeric SID, but Windows writes some SIDs as aliases such as `LA`. The test
  compares with the current user's DACL rendered by the same system converter.

- On Windows the editor unit test that preserves the original fixture refusal
  looked for its trace path with doubled backslashes, but Node's test runner relays a
  test file's stderr unchanged. The test compares the paths as written, and a failure
  shows the child's output. The coverage-metadata test gives each child run 60 s
  rather than 15 s.

- The Linux editor host aborted on `ubuntu-24.04` runners with "The SUID sandbox helper
  binary was found, but is not configured correctly". Ubuntu 24.04 mediates unprivileged
  user namespaces, so Electron could not start its namespace sandbox. The verified host is
  now installed root-owned under `/opt/rigor-editor-host`, and an AppArmor profile grants
  `userns` to that one binary, the form Ubuntu ships for its own VS Code package. The
  Chromium sandbox stays enabled, nothing runs with `--no-sandbox`, and the step asserts
  that the system-wide restriction is still on.

- The Windows editor host refused the bound Git with "native file differs from its
  retained parent and name". `shutil.which` returns `git.EXE`, in `PATHEXT`'s case, for
  the entry `git.exe`, and the editor compares final paths exactly. The launch inputs are
  now bound with the spelling of their real path: Git, the test Python and the temporary
  root. A path that reaches its target through an alias is still refused, and a Windows
  test checks the spelling on real NTFS.

- Committing through the pre-commit hook could leave the commit empty. A pathspec,
  `-a` or `--git-dir` commit exports `GIT_INDEX_FILE`, and with `--git-dir` also
  `GIT_DIR` and `GIT_WORK_TREE`, as absolute paths to the repository. The editor unit
  tests that `make editor-check` runs create their own repositories with Git, and that
  Git inherited the variables and rewrote the outer index. `make editor-check` and
  `make editor-coverage` now start the editor commands without every variable
  `git rev-parse --local-env-vars` lists, and a test runs both targets to check this.

- The black ANULUM company logo, `docs/assets/anulum_logo_company.jpg`,
  resolved to `Apache-2.0`. It is an owner mark, named by
  `LicenseRef-Owner-Supplied-Emblem` as one of "the ANULUM logos", and now
  joins the owner-mark override in `REUSE.toml`.
- Raise the VS Code extension's development-tool overrides to glob 14.0.7
  (GHSA-qxr8-q827-836c) and minimatch 11.0.10 (GHSA-cf2h-pxjq-68xw,
  GHSA-c859-jr93-m5j4), and lock cross-spawn 7.1.2 (GHSA-ghv9-86vm-4v8m,
  GHSA-m6qr-m48x-3xhh) inside ESLint's range. typedoc 0.28.20 still keeps
  minimatch 10.2.6, which has no patched release, so the npm audit reports
  that one path until typedoc accepts minimatch 11.

- A lockfile holding a URL that `urllib` cannot split, such as an unclosed IPv6
  host, is refused `unparseable` instead of ending the whole repository audit.
  Cargo Git sources, Pipenv `file` URLs, pnpm tarballs and Yarn Berry
  `#commit=` locations raised `ValueError` out of the scan, so one hostile
  tracked lockfile cost every other finding. Each of those splits now goes
  through one refusing helper. The registry host reader already answered no
  host for such a URL, and Yarn 1 splits a URL only after that reader accepts
  it.

- `rigor import-sarif` no longer crashes on a long `uriBaseId` chain. Each
  result's base chain was resolved by recursion, once per result. A crafted
  file chaining 2000 `originalUriBaseIds` entries raised `RecursionError` out of
  the import, and the cost per result grew with the square of the chain's
  length. The chain is now walked without recursion, through at most 64 entries
  (`MAX_URI_BASE_CHAIN`). A longer chain skips its result as
  `uri-base-chain-too-long`, a cycle is still `uri-base-cycle`, and each base is
  resolved once per run.

- The v2 effect journal, permit anchor store, permit consumption ledger and
  recovery evidence store no longer import `fcntl` when they are imported. On a
  platform without POSIX file locks, such as Windows, importing them raised
  `ModuleNotFoundError`; now they import, and taking one of their locks is
  refused by name before any lock is attempted.

- Retained policy and context sources now bind their parent directory's
  complete entry list, names and inode numbers, as well as its metadata. On hosts
  with coarse directory timestamps, such as Linux kernels without multigrain
  timestamps, an entry added, removed or replaced beside the source within one
  clock tick left the directory metadata unchanged and was not refused.

- Refuse a symbolic-link or non-directory internal record lock parent with the
  intended validation error. Linux reports a symbolic-link parent opened as a
  directory as ENOTDIR, so callers received NotADirectoryError instead of
  ValueError. Internal record storage also refuses a host that lacks
  O_DIRECTORY or O_NOFOLLOW instead of opening paths without them.
- Balance eight complete test partitions per interpreter from a shared,
  checkout-owned module timing snapshot while retaining every coverage gate.

- Preserve pre-existing installer temporary files when another installation
  already occupies the temporary path.

- Keep shard coverage tied to the checkout's complete source directory and close
  report data after each coverage gate and XML export.

- Update the editor tooling's locked qs dependency to fix comma-array serialisation.

- Enforce the context resolver's own format subset and verify complete retained
  work records under explicit reference budgets.

- Refresh immutable artifact, Node setup, CodeQL and Scorecard action revisions.

- Refresh the digest-pinned Python image and reproducible Debian package snapshot.

- Partition the complete test collection for every supported interpreter and
  require a verified same-attempt coverage union before publishing stable CI checks.

- Rebind coverage residual records to their current executable owners and retain
  the nested-symbol drift check.
- Keep CI subprocess imports anchored to the checkout and combine identical
  installed/source coverage paths without lowering the coverage threshold.
- Validate immutable Scorecard action references without freezing an obsolete
  dependency version in the public-evidence test.

### Changed

- The pinned tools are Trivy 0.77.0, OSV-Scanner 2.7.1, Typos 1.53.0, Buildx 0.39.1
  with BuildKit 0.35.2, and the CodeQL bundle 2.27.7. The workflows use
  `actions/checkout` 7.0.1.
- The runtime range of `cryptography` is now `>=50,<52`, and the locks install 51.0.1.
- The Python locks hold the newest compatible releases of 2026-12-15, seven days old
  or more.
- `make lock` also makes the lock of the Windows tests, from its own input file
  `requirements/test-windows.in`. It lacked pydoclint and the format checkers. The `uv`
  that makes the Semgrep lock is pinned in the CI lock.
- The `native` extra accepts tree-sitter 0.27, which the checks have run with since
  2026-12-14. A test now refuses a dependency or an extra in `pyproject.toml` that
  does not admit the locked version.
- `rigor tier0-audit` starts the core rows C01 to C50 at first-party source in any
  language it knows, and no longer only at a `[project]` table.
  - A repository with code and without that table goes from 50 `pending` cells to `gap`,
    `check`, `n/a` or `y`. Its code did not change; the rows were not evaluated before.
  - A row whose marker does not know one of the languages is `check`, never `y`. C15,
    C25, C27 and C33 are `n/a` without Python code. C46 and C47 are `check` where
    `pyproject.toml` only configures tools and nothing declares a package.
  - Scaffolds stay `pending`: documentation, licences, CI files, tests alone, vendored
    or generated code and bare package markers start nothing.
  - A source file too large to read (above 8 MiB) counts as source, unless its path
    takes it out.
  - A repository with a `[project]` table keeps every cell. Known limit: its code in
    other languages is not judged by these rows. The result names the languages.
- An executed SARIF import no longer launches through util-linux `prlimit`.
  - Bubblewrap reports its sandbox child on an info descriptor and waits on a block
    descriptor. RigorFoundry confirms that child as Bubblewrap's own, the first
    process of the new process namespace. It sets the child's soft and hard
    file-size limits to the SARIF limit plus one byte, and only then lets the tool
    start.
  - A child that is not reported by the run's deadline, cannot be confirmed or
    cannot take the bound is ended before the tool starts. Such a run is refused as
    `bound-unconfirmed`.
  - Binding records name the launch vector `rigor-foundry-bwrap-v2`, with the
    attested Bubblewrap's identity and `cap_method: parent-prlimit`.
  - Records with `rigor-foundry-prlimit-bwrap-v1`, written by earlier runs, still
    verify by their own fields. A record that mixes the two versions is refused.
  - The provisional `launcher_provenance` module and its schema are removed.

- The audit's row C23 now checks for Ruff D with the NumPy convention and a
  pydoclint CI step. The checker recognises direct commands, Python
  wrappers and module-based visitor checks with recorded rule ceilings.
  The marker describes committed configuration. Actual counts and
  enforcement depend on the CI run.

- The descriptive naming guard accepts the FIPS 204 ML-DSA class names
  (`MLDSA44`, `MLDSA65` and `MLDSA87` followed by the key kind) as standard
  identifiers. A planning code on the same line, or one that only resembles them,
  is still refused.
- The header guard refuses an AGPL-3.0-or-later path in `REUSE.toml` that names
  no repository file, so a renamed hybrid module cannot leave a stale
  declaration behind. The metadata guard refuses a `License ::` classifier
  beside the PEP 639 licence expression, whatever the build backend accepts.
- The commit message guard reports a subject longer than 72 characters as a
  note and accepts the commit. The length is a guideline for readable history;
  a Conventional Commits prefix, vendor-neutral attribution and the Seat
  trailer still refuse a commit that breaks them.

- The README's header image and closing logos load from absolute
  `raw.githubusercontent.com` URLs, so they also render on PyPI, where the
  README is shown without the repository's `docs/assets/`. The GitHub Actions
  security and lockfile integrity paragraphs, which later changes had appended
  after the logo block, now close the Command surface section with the other
  scanner guides.

- The README ends with the PROTOSCIENCE logo above the ANULUM "aaa" mark and
  the Fortis Studio logo, at fixed heights, before the text and data mining
  reservation; the earlier block showed only the ANULUM company logo and Fortis
  Studio. `docs/assets/brand/` carries the owner's brand kit (PROTOSCIENCE, the
  ANULUM "aaa" mark and the AGENTIC emblem and logo, in colour and white) as
  byte-identical copies with `SHA256SUMS`. REUSE.toml licenses the kit and the
  README logos as owner-supplied marks.

- The editor toolchain moves from Node.js 22.23.3 to Node.js 26.14.0, the
  current long-term support release. The editor, security and SBOM workflows,
  the workflow policy and the development documentation name the same version.
  Windows native payloads record the Node.js version that built them, so the
  first build after this change records 26.14.0.

- `rigor report-diff` emits schema 1.1 and reports related-anchor changes
  for retained candidates when both inputs use audit report 1.4. Historical
  report-diff 1.0 records still replay with their original digest.

- `rigor sarif --profile github-code-scanning` emits a GitHub code-scanning
  profile of the SARIF export with only reviewed `valid` results, declared counts
  of the omitted states and the canonical document's digest. It refuses GitHub's
  documented upload limits, and more than 5,000 results, before writing anything.
  The default export is unchanged.

### Security

- The isolated Semgrep lock has no advisory that pip-audit knows any more, and
  the Security workflow audits it like every other lock.
  - Semgrep moves to 1.189.0 in the lock and in the policy-scan image, which
    ends the OpenTelemetry advisories. `requirements/semgrep-overrides.in` puts
    mcp 1.30.0 and wcmatch 13.0.2 in place of the affected versions that
    Semgrep asks for, so the lock installs with `--no-deps`.
  - starlette 1.11.2, python-multipart 0.0.37, bracex 3.4 and wcmatch 13.0.2 end
    eight advisories that stand only in the repositories of these packages and
    that pip-audit does not report. A scan does not start the server that uses
    the first two.
  - The official image still carries affected versions of six packages.
    `docs/security.md` names their 23 advisories, with a review by 2027-01-22,
    and the one of anyio 4.16.0, which has no repaired release.
  - `make lock` makes this lock with `uv`, as pip-tools cannot replace a version
    that a package demands.
- mkdocs-material 9.8.3 builds the documentation site. It repairs two
  advisories of the privacy plugin, which the site does not use.
- The VS Code extension's development lock takes repaired releases of eight
  packages whose advisories the npm audit gate does not report: glob 15.0.5,
  minimatch 11.0.14, `@isaacs/nonrecursive-glob-match` 1.1.7, brace-expansion
  5.1.6, path-scurry 4.1.2, flatted 3.6.1, markdown-it 14.4.0 and
  linkify-it 5.0.4. No package of the extension itself changes. minimatch
  10.2.6 under typedoc stays as it was.
- The VS Code extension's development lock takes parse5 8.1.1 and the entities
  9.0.0 it requires. parse5 8.0.1 is affected by GHSA-wp8c-jm64-5g84, a denial
  of service through incorrect low-surrogate pairing, which the npm audit gate
  refused on 2026-12-21 because no waiver covers it. The fix is the patched
  release, not a waiver.
- An audited repository's own Git configuration can no longer run a program
  during an audit. Every Git command RIGOR runs pins `gpg.program`,
  `gpg.ssh.program` and `gpg.x509.program` to a reserved path that does not
  exist, as it already pins the hooks path and the file-system monitor. Before,
  a repository that named its own signature verifier ran it whenever Git
  checked a signature, for instance for F20 or under `log.showSignature`, and
  that verifier could report any signature as good. The F20 signature status
  now uses the `ssh-keygen` found below the trusted Git roots. Without one, the
  status is unreported and F20 is a gap.
- The owner renewed the two npm audit waivers for TypeDoc's minimatch 10.2.6
  copy (GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4) on 2026-12-21 until
  2026-12-28. TypeDoc 0.28.20 is still the newest release, minimatch has no
  patched 10.x release, and the upstream fix (TypeStrong/typedoc#3177) is open
  and unreleased.
- The sandboxed tool of every built-in profile and of the executed SARIF import
  no longer inherits the descriptor Bubblewrap was run from, nor the caller's
  standard input.
  - `stream_process` opens the attested Bubblewrap itself and runs it through
    that process's `/proc/<pid>/fd` link. It closes the descriptor once the exec
    is done.
  - Only the descriptors passed on purpose reach the sandbox, and standard input
    is `/dev/null`.
  - A link the child may not open is refused as `SandboxLaunchRefused`, with no
    fallback to another path.

- The VS Code extension's development lock takes semver 7.8.6. Version 7.8.5
  is affected by GHSA-rfgr-cjwv-66j6, a regular-expression denial of service
  in range parsing, which the npm audit gate refused on 2026-12-16 because no
  waiver covers it. The fix is the patched release, not a waiver.
- The two npm audit waivers for typedoc's minimatch 10.2.6 copy
  (GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4) expired on 2026-12-11. The owner
  renewed them on 2026-12-14 until 2026-12-21: TypeDoc 0.28.20 is still the
  newest release and no patched minimatch 10 exists.
- The container's Debian security feed moves from the 2026-12-08 snapshot to
  the 2026-12-15 snapshot (20261215T210359Z), the first one that carries
  shadow 1:4.17.5-0+deb13u1. It fixes CVE-2026-150246 in login.defs and
  passwd, which the image scan reported as HIGH on 2026-12-18.
- The container's Debian security feed moves from the 2026-12-04 snapshot to
  the 2026-12-08 snapshot (20261208T173612Z), the first one that carries
  glibc 2.41-12+deb13u6. It fixes CVE-2026-136270 in libc6 and libc-bin,
  which the image scan reported as HIGH on 2026-12-14.
- The npm audit of the VS Code extension runs through a gate that accepts a
  finding only under an unexpired waiver in `.github/dependency-waivers.json`.
  A waiver names one advisory on one development-only lock path and version,
  resolved by exactly one direct development tool, and lasts at most seven
  days. The dependency-waiver guard refuses every other waiver, all Python
  waivers and expired ones. The first two waivers cover typedoc's minimatch
  10.2.6 copy (GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4) until 2026-12-11.
- The container's Debian security feed moves from the 2026-11-24 snapshot to
  the 2026-12-04 snapshot (20261204T051318Z), the first one that carries
  OpenSSL 3.5.10-1~deb13u1. It fixes CVE-2026-107494 and CVE-2026-124709 in
  libssl3t64, openssl and openssl-provider-legacy, which the image scan
  reported as HIGH on 2026-12-05.
- The hash-locked CI and security-scanner requirements move filelock from
  4.2.4 to 4.3.3. The 2026-12-05 advisories (one medium, GHSA-fmp2-7mgr-gp5h,
  and low-severity reports) are fixed from 4.3.0. Only filelock and its two
  hashes change in `requirements/ci.txt` and `requirements/security.txt`.
- Refresh the pinned Debian security snapshot to include the patched Zstandard
  library (libzstd1 1.5.7+dfsg-1+deb13u1, CVE-2026-124851) while retaining the
  digest-pinned container base.

- Refresh the pinned Debian security snapshot to include the patched Kerberos
  libraries (krb5 1.21.3-5+deb13u2) while retaining the digest-pinned container base.

- Update the verified Trivy release to 0.76.1 for the Go certificate distrust
  mitigation for CVE-2026-111943, retaining all three payload digest checks.

- Refresh the hash-locked tooling environment and align shared scanner dependencies.
- Refresh the pinned Debian package snapshot to include patched PCRE2, Perl,
  SQLite and libssh2 packages while retaining the digest-pinned container base.
- Update the VS Code extension's js-yaml lock to 4.3.2 for GHSA-2883-xcg3-v3hh.
- Override the VS Code extension's development tooling to glob 14.0.2
  (GHSA-3g3m-2fjr-6pw4) and minimatch 11.0.1 (GHSA-g3hv-75wg-m249) for every
  tool except typedoc. typedoc 0.28.20 calls minimatch's `matchOne`, which
  minimatch 11 made private, so it keeps minimatch 10.2.6, and the npm audit
  reports that one path until a compatible typedoc release. A test pins the
  override set, so no other package can resolve an unpatched copy.

- Run Semgrep outside the audited dependency profiles: the repository policy scan
  uses the official digest-pinned image without network access, and the scanner
  tests use a separate hash-locked environment. Semgrep pins dependencies with
  published advisories. A guard keeps the image and the lock on one version and
  keeps Semgrep out of the audited interpreter.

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
