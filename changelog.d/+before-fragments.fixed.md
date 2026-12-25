<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased changes
-->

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
  - C49 is met only when first-party source names CODATA 2022. The title of the standard in
    a page, a test or the claims file of a release satisfied it before.
  - Fragments in `changelog.d/` satisfy no row, like `CHANGELOG.md`.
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
