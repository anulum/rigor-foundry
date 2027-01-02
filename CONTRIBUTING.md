# Contributing

## Before editing

1. Read `ARCHITECTURE.md`, `VALIDATION.md`, and the public roadmap.
2. Use a fork or isolated worktree and submit a focused pull request. Maintainers
   additionally claim exact paths before editing a shared worktree.
3. Keep public product code, internal audit evidence, and adopter-specific
   findings in their defined boundaries.
4. Keep each branch and pull request limited to one coherent responsibility.

## Environment

Use Node.js 26.15.1 for the editor toolchain alongside the Python environment.
The extension runs inside VS Code's own runtime; the Node pin applies to its
development tools.

```bash
python3 -m venv .venv
make install
make install-hooks
```

An editor that knows development containers offers `.devcontainer` instead. It has the same
Python minor version and the same Node.js as CI and runs `make install` when it is created.
Its Python environment is outside the checkout, so one that you made on the host stays as it
is. Run `make install-hooks` where you commit.

Commit on Linux x86-64. The hooks start `.venv/bin/python`, and the pinned linters are programs
for that system. The tests and the editor run on Windows and macOS too, and CI runs them there.

The installer first installs the hash-locked source-build backends from
`requirements/bootstrap.txt`, then installs the development lock without
build isolation, the verifier profile used by the signed provenance tests and the grammars
of the native analysis, which the second type checker reads.
Source distributions therefore use the admitted backends
rather than downloading a separate build environment. Native source builds
require a C/C++ compiler and the interpreter's development headers; PyYAML's
LibYAML extension also requires the LibYAML development headers and library.

## Dependency maintenance

A new dependency needs a reason in the message of its commit: what it does that the standard
library and the present dependencies do not. Before it comes in, look at:

- its source repository, its latest releases, and its open advisories;
- its licence, and the licences of the packages that it brings with it;
- how many packages it brings, and whether they have wheels for every supported Python version
  and system;
- whether it can stay out of the package. The package itself needs only `cryptography` and
  `PyYAML`. What one function needs is an extra, and a tool that runs as a program of its own
  gets its own lock.

The version comes from the official index and enters the locks with its hashes. An archive that
no index serves is pinned by its SHA-256 digest in the tool that installs it. From then on the
audits in [Dependency advisory audits](docs/security.md#dependency-advisory-audits) follow it.

Maintainers review dependency alerts and available versions weekly. Python
updates use an owner-controlled batch because the automated updater removes
lock-generation provenance. Regenerate affected hash locks with the pinned
`pip-tools` on Python 3.11, or the Semgrep lock with the pinned `uv`. Retain their
generation commands and mandatory metadata, and align shared versions across
build, CI, runtime, security and test inputs. The source-build bootstrap also
constrains shared versions to the CI lock; regenerate it after a CI lock update
with `make lock-bootstrap`.
The security lock follows the same Python 3.11 generation contract;
its exact command is in [Security-tool lock maintenance](docs/security.md#security-tool-lock-maintenance).
Record upstream compatibility bounds when a newer release cannot be installed.
Verify the complete dependency diff and scoped checks before review;
remote CI validates the published commit. Dependency detection and alerts remain
enabled. CodeQL action steps are updated together to keep their versions equal.

Windows native tests use `requirements/test-windows.txt`, which includes the
Windows dependencies of the test environment and the complete runtime lock.
`make lock` regenerates it with the other locks. Its input file
`requirements/test-windows.in` names the one package that only Windows needs, so
any machine with Python 3.11 can make the lock. When a tool gains another such
dependency, `python -m pip check` fails in the native CI profiles: add it there.

The runtime and test locks constrain that lock to the reviewed shared versions. Install
the result after the bootstrap using
`python -m pip install --require-hashes --no-build-isolation -r requirements/test-windows.txt`
and verify it on each supported Python version before updating the native CI
profiles.

`python -m deptry src` refuses an import of the package that `pyproject.toml` does not
declare, and a declared package that nothing imports. A finding is read, and no declaration
is removed automatically. `python -m tools.check_lock_inputs` names every lock that was not
made again after a change of its input files, in CI and as a pre-commit hook. The quality job
type-checks the tests without `requirements/test.txt`, so a package that `requirements/test.in`
names has to be in `requirements/ci.in` or `requirements/provenance.in` too. The same command
names one that is missing there.

The groups `dev` and `docs` of `pyproject.toml` name the tools of a contributor; no
installation of the package offers them. `pylock.toml` holds these groups, the package's
dependencies and its extras in one lock after PEP 751, for every supported system:

```bash
uv venv
uv pip sync --require-hashes pylock.toml
uv pip install --no-deps -e .
```

`make lock-export` makes it with the versions of the locks in `requirements/`, and `make
lock` ends with it. `python -m tools.check_lock_export` names every version and every file
that differs from those locks, in CI and in the local preflight.

`requirements/random-order.txt` holds `pytest-randomly`, which shuffles the tests of the
hosted partitions. It is a lock of its own because an installed `pytest-randomly` shuffles
every pytest run of its environment. `tests/test_random_test_order.py` needs it; install it
after the test lock with `--require-hashes`.

## Quality contract

- Public Python symbols use complete typing and NumPy-convention docstrings.
- pydoclint checks that each docstring in `src/rigor_foundry` agrees with its
  signature, with the options in `[tool.pydoclint]`.
  `python -m tools.check_docstring_budget` holds its findings to the ones recorded
  for each class and function in `tools/docstring_budget.toml`, in CI and as a
  pre-commit hook. The record only shrinks. When a change repairs a docstring, remove
  its entry in the same change, and fix the docstring to the signature, never the
  reverse. A new, renamed or moved definition has to agree with its signature.
- A function has a cyclomatic complexity of at most 10, which is `max-complexity` in
  `pyproject.toml`. `python -m tools.check_complexity_budget` holds the older functions
  above it to their own ceilings in `tools/complexity_budget.toml`, in CI and as a
  pre-commit hook. A change can neither raise nor add a ceiling, compared with the commit
  before it. Split a new, renamed or moved function that exceeds the limit. The same limit
  holds for the editor, where a unit test keeps the ceilings.
- `python -m tools.check_api_breaks` compares the public Python API with a base commit, in CI
  and as a pre-commit hook. Name the full path of a changed or removed name in a `changed`
  or `removed` fragment, such as `rigor_foundry.addendum_g.declared_paths`. A name that the
  newest release does not have needs no entry, and the check prints it. A name that the
  stable contract holds breaks only with a new major version.
- `python -m tools.check_import_contracts` holds the imports inside the package to
  `tools/import_contracts.toml`, in CI and in the local preflight. An import that breaks a
  contract belongs into another module; an exception needs its reason in that file. An
  exception whose import has gone fails too.
- `python -m tools.check_doc_examples` runs the Python examples of the pages and the
  docstrings. An `Examples` section with `>>>` lines states real behaviour.
- `python -m tools.check_accessibility` checks every page of the built site in Chrome. Run
  it after `make docs-build` when a change touches the look or the scripts of the site.
- Record each change that a user, an operator or a contributor notices as a fragment in
  [`changelog.d`](changelog.d/README.md), not in `CHANGELOG.md`.
  `python -m tools.check_changelog` builds the section of the next release from the
  fragments without writing it, in CI and in the local preflight.
- `python -m tools.check_dead_code` runs Vulture and compares its findings with
  `tools/dead_code.toml`, in CI and in the local preflight. A finding is no proof that code
  is dead. Finish what should use the code, remove it with a proof that nothing needs it, or
  record why it is there.
- `python -m tools.check_links` needs the file and the heading of every local link in a
  Markdown page, in CI and in the local preflight. A weekly run asks the addresses of other
  sites as well (`--online`).
- `python -m tools.check_prose` refuses phrases that say nothing in a Markdown page, in CI
  and in the local preflight.
- `python -m tools.check_registers` holds `module-size-decisions.json` and
  `coverage-residuals.json` against the files, as a pre-commit hook. After a change to
  a file or function that an entry names, read it again and renew the entry in the
  same change. A file above the size threshold needs a split or a decision, and so does
  a file above the number of lines that its own decision names. A guard that no input can
  reach keeps its code: put `# pragma: no cover` at it with the reason beside it, test what
  makes it unreachable, and enter both as a `runtime-invariant`. The check refuses the
  comment without the entry and the entry without the comment.
- Strict MyPy and Ruff must report zero errors on touched scope.
- `python -m basedpyright --warnings` is the second type checker, with the standard rules
  of Pyright and the settings in `[tool.basedpyright]`. It reads the same trees as MyPy and
  must report nothing, in CI and in the local preflight. Repair the type where it is
  declared; do not switch a rule off for a finding.
- Editor TypeScript and JavaScript use typed ESLint, both strict TypeScript
  compiler projects, dependency-cruiser, Knip, Prettier and validated TypeDoc. Every maintained editor
  runtime, test, support, launcher and tool-configuration owner has a 100%
  coverage requirement.
- Tests exercise real package, CLI, Git, filesystem, serialisation, and process
  boundaries. Mock-only claims, import-only tests, assertion-free smoke tests,
  generic coverage files, and private-helper-only tests are not accepted.
- A test that passes a wrong type on purpose names the argument with `invalid_arguments`.
  `docs/ci-testing.md` says why, under "Declared types at run time".
- Three tests compare a text that people read with its approved form in
  `tests/__snapshots__`: the published conformance files, the lockfile summary and the task
  of a verified finding. When a change alters one on purpose, run its test file with
  `--snapshot-update`, read the difference line by line and commit it with the change.
- Boundary-crossing changes include an integration or end-to-end test.
- Security suppressions are narrow, code-specific, and justified by the real
  execution boundary.
- New controls define evidence, applicability, remediation, and acceptance
  contracts; they never silently pass when unsupported.

The release metadata guard, `python -m tools.check_metadata`, binds the project,
package version, citation, archive and licence identities. Keep
`src/rigor_foundry/version.py` as an optional module docstring followed by exactly
one assignment of a string literal to the sole target `__version__`. Comments
are permitted; additional statements, repeated assignments, annotations,
computed values and additional targets are rejected. The guard parses this
source without importing or executing it. Its dedicated tests exercise copied
repository metadata and the real module command, including malformed or missing
input failures. The command prints fixed status; detailed findings remain
available through the in-process `metadata_errors` API.

Citation identity is parsed as YAML rather than extracted from text lines.
`CITATION.cff` must contain one mapping with unique string field names;
`version` and `repository-code` must have string values, and `license` the
list of the repository's licence identifiers, `Apache-2.0` and
`AGPL-3.0-or-later`. YAML
comments, quoting, escapes, block strings and flow mappings preserve their
parsed meaning. Duplicate names, including equivalent escaped spellings,
invalid syntax and incorrect identity types fail validation. This checks
release identity, rather than the complete Citation File Format schema.

The separate `python -m tools.check_release_tag <tag>` guard uses only the
standard library so it can run before dependency installation. It requires a
project table with a three-component string version and an exact `v`-prefixed
tag. Invalid version values are findings; unreadable or malformed manifests
produce a fixed failure status at the CLI boundary. Trusted API callers retain
the underlying read or parse exception. Dedicated tests copy the actual guard
and complete manifest and run both normal Python and `python -S` processes.

The repository conformance audit distinguishes necessary third-party technical
names from agent identity, authorship and branding. Its conservative lexical
policy currently registers the supported native JSONL format name in explicit
format, source, transcript, message or subset context. Attribution cues in the
same paragraph take precedence; other or ambiguous names require review and an
explicit policy extension. Public fixtures use descriptive synthetic identities,
including synthetic session UUIDs, rather than actual session or seat labels.
The audit also recognises exact private boot filenames as active exclusions in
the maintained Git, Docker, VSIX and MkDocs projection settings. Comments,
ordinary references and attribution use the same public identity rules.

The local-only dependency guard permits explicit `urllib.parse` imports and its
documented parsing/quoting exports. It continues to reject the `urllib` root,
clients, mixed imports, wildcard or unknown exports and relative lookalikes.
This static import check complements the runtime sandbox; it does not establish
network isolation, detect arbitrary dynamic loading or validate parsed URLs.

Run focused tests locally:

```bash
.venv/bin/pytest -q tests/test_models.py
make preflight-fast
```

A warning in a test is an error. A test that expects one says so with `pytest.warns`.

`make editor-check` runs the editor's complete lint, format, strict typing,
documentation and unit checks. The commit hook runs that same target; the
pre-push hook uses `make preflight-fast`, which combines Python checks with
the editor checks. These commands require the locked editor dependencies. The
editor tests start `rigor` and `python` from the environment of `$(PYTHON)`, which is
`.venv` by default. The targets stop when `rigor` is not installed there.

Both preflights run every static check of the hosted quality job, with the arguments
that stand in its workflow. `tools/hosted_checks.py` names the steps that do not run
locally, each with the reason. A new hosted step or command that it does not know stops
the preflight, so whoever adds one decides whether it runs before a push.

Typos and the four linters are Linux x86-64 programs. Install Typos once with
`python -m tools.install_typos`, and the linters with the commands in
[CI testing](docs/ci-testing.md#workflows-shell-scripts-and-container-definitions).
`make typos`, `make lint-shell` and `make lint-formats` run these checks alone. Prose in
Markdown is written in British English; code, addresses and link targets keep their own
spelling.

The full `make preflight` additionally runs native editor coverage, including
the actual single-folder and multi-root Extension Development Hosts. On a Linux machine without a display,
run `xvfb-run -a make preflight`. The direct `python -m tools.preflight` command
checks Python and repository policies, builds the documentation, and verifies a
new wheel and source distribution in a temporary directory. It uses the same
wheel metadata and Twine checks as distribution CI. Make adds the native editor
toolchain. See [editor verification](docs/vscode-integration.md#development-and-verification)
for the standalone commands and host requirements.

Authoring sessions reserve the exhaustive matrix for CI under fleet
resource policy. External contributors may run it locally with
`ALLOW_LOCAL_FULL_TESTS=1 make test`; the same matrix remains a required remote
gate.

## Commits and review

Commits are atomic and use Conventional Commits. Agent-assisted commits
contain exactly one vendor-neutral `Seat:` trailer and exactly one authorship
line; human and external contributor commits do not add these internal fleet
trailers:

```text
Seat: <seat-id>

Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)
```

A file that you add or change ends both copyright lines of its header in the current
year (UTC). A file that you do not touch keeps its year. The commit hook checks both, and
so does `python -m tools.check_headers`.

Before a maintainer publishes a change, they read its complete diff against the
project's rules, run every gate on exactly the commit to be published and record
the outcome. A change to signatures, permissions, sandboxing or a wire format is
also named for a second reader. The hosted CI then validates the published commit;
a failed run is repaired before anything else is published. External contributions
follow the ordinary fork and pull-request review flow.

Unless a contributor explicitly marks a submission as “Not a Contribution,”
contributions intentionally submitted for inclusion are licensed under
Apache-2.0 as described by section 5 of [LICENSE](LICENSE). No contributor
licence agreement is currently required.

## Internal material

Maintainers keep coordination logs and handovers outside this repository.
Repository-local `docs/internal/` is ignored and may hold non-public product audit
evidence; external contributors should not create it.
Never commit credentials, private repositories, internal plans, or audit
reports containing proprietary source excerpts.

## Workflow changes

The small [CI coordinator](.github/workflows/ci.yml) calls five same-revision
workflows for repository quality, the Python test matrix, coverage publication,
distribution integrations and the VS Code host. Update the versioned
[workflow inventory](.github/ci-workflows.json) whenever jobs or ownership change.
Every executable job has exactly one declared category and owner.

A job gets the least rights that its steps need. One that may do more than read the source
has an entry in `tools/workflow_rights.toml` with exactly its rights and the reason;
`python -m tools.check_action_pins` compares them with every workflow. It also refuses a
workflow or an action that reads a stored secret. The token of the job is allowed.

Each supported Python interpreter keeps 16 Linux shards, four at a time on each of
four machines. Windows and macOS
producers provide native data for the same exact interpreter version. Native
jobs and the Windows editor hosts use the isolated CI Python action. It verifies
the pinned uv archive SHA-256 before extracting and running the executable in a
fresh runner directory. Its managed x64 CPython catalogue supplies patch versions
that GitHub's runner cache and setup-python manifest omit on those platforms.
The action verifies the exact runtime, bootstraps bundled pip and keys its cache
by interpreter identity and lock files. The union requires all 16 shards and
both native platforms with matching source, Git revision, run ID and attempt.
Parent calls, subtests, JUnit and the original
branch databases are validated before reporting. The package-wide 98% gate and
exact native-dispatch gate remain separate from the Python 3.12 whole-file 100%
gate for the native backend and its maintained tests.

Ordinary native profiles always exclude the two separately required primary
acceptance owners. The Windows Python 3.12 `native-primary` job runs those two
unchanged owners, requires all twelve successful controls and enforces their
complete test-owner coverage. Its artifact is separate from ordinary native
artifacts and never enters the ordinary coverage union. Both roles are required
by the test category and the aggregate CI gate.

Native receipts use schema version 2 and explicitly bind `ordinary` or `primary`.
Old mixed or unannotated receipts are refused. Before any ordinary branch data
is read, the consumer checks database file and context metadata for reserved
owners. Linux ordinary shards exclude those modules before collection imports;
they remain mandatory in the separate primary acceptance job.

Native tooling qualification runs on every supported interpreter and consumes two distinct
Windows artifacts: `RIGOR_NATIVE_PRIMARY_EVIDENCE_DIR` names the primary artifact of Python
3.12 and `RIGOR_NATIVE_WINDOWS_EVIDENCE_DIR` names the ordinary artifact of the interpreter
itself. They must never point at the same producer. A retained older ordinary artifact also needs its
exact source checkout through `RIGOR_NATIVE_WINDOWS_SOURCE_ROOT`, and must meet
the current versioned receipt contract. Local ordinary receipts retain their
local venue; hosted admission requires the GitHub venue and current run identity.

SARIF schema tests consume the OASIS SARIF 2.1.0 Errata 01 schema through
`RIGOR_SARIF_SCHEMA_PATH`. Its URL and SHA-256 have one tracked source,
`tools/sarif_schema_pin.py`. The shard job fetches the schema before the tests
and checks the digest, and the tests refuse a copy whose digest differs. To run
them locally, fetch it the same way and point the variable at the file:

```bash
curl --proto '=https' --tlsv1.2 --fail --location --output sarif-schema-2.1.0.json \
  "$(python -m tools.sarif_schema_pin url)"
printf '%s  %s\n' "$(python -m tools.sarif_schema_pin sha256)" sarif-schema-2.1.0.json \
  | sha256sum --check --strict
export RIGOR_SARIF_SCHEMA_PATH="$PWD/sarif-schema-2.1.0.json"
```

After workflow edits, run the linters and focused policy tests, then the normal
action-pin guard; it also checks the complete inventory and graph:

```bash
python -m tools.check_shell_and_containers
python -m tools.check_ci_workflows
python -m pytest tests/test_ci_workflows.py tests/test_ci_native_workflows.py tests/test_check_ci_workflows.py tests/test_ci_workflow_steps.py --cov=tools.ci_workflows --cov=tools.ci_native_workflows --cov=tools.check_ci_workflows --cov=test_ci_workflows --cov=test_ci_native_workflows --cov=test_check_ci_workflows --cov=test_ci_workflow_steps --cov-branch --cov-report=term-missing --cov-fail-under=100
python -m tools.check_action_pins
```

Quality CI runs the same tests and a digest-verified Actionlint 1.7.12 binary.
The CI gate requires success from every category, including the complete Python
matrix. Coverage upload keeps its OIDC permission and runs only after tests;
failed, cancelled or skipped categories fail the aggregate.
Before publishing a workflow migration, verify the emitted category and
aggregate check names against actual required contexts and bind the stable
aggregate accordingly. Local validation does not activate hosted protection.

Native observation admission also requires the emitted scheduling strategy and
advisory duration snapshot to match the source-bound receipt identity. The
producer refuses publication after mismatched finalisation output, and the
consumer refuses changed observations even if their artifact digest was updated.

Editor native artifacts have a separate Windows producer. It runs the locked
MSVC build once and binds the payload to the complete editor source inventory
and current GitHub revision, repository, run and attempt. Its downstream editor
jobs admit that exact artifact before executing tests. Four actual profiles cover
both supported OS families at the minimum and pinned current host versions.
The required consumer validates all original producers and the complete
source/compiled-map identity before the whole-owner 100% union and both VSIX
packages. Keep producer, admission, matrix, union and packaging order aligned
with `tools.ci_editor_workflows` and its
dedicated `tests/test_ci_editor_workflows.py` contract cases. The local
`native-artifact.mjs pack` command retains genuine existing bytes with a local
receipt; it cannot substitute for the required hosted build.
