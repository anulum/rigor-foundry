<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — Interpreter test partitions and coverage
-->

# Interpreter tests and coverage

Each advertised Python interpreter runs the complete pytest collection in 16
partitions on four machines. A hosted machine has four processors and a run of
pytest uses one, so each machine runs four partitions at the same time. Before any
partition starts, one `shard-plan` job writes one plan per interpreter
(`rigor.test-shard-plan.v1`), and every partition of that interpreter reads it; no
partition chooses its own modules.

The partitions wait for that plan alone. The Windows and macOS jobs run beside them, and
the union at the end needs all of them. The tests that read what the two Windows jobs have
recorded are in `tests/test_native_hosted_evidence.py`. The `native-quality` job downloads
both records and runs that file on every interpreter, each with the ordinary record of its own.

- **Discovery.** The plan job finds the modules without importing them: every
  `tests/**/test_*.py`, minus the separately required primary modules and the
  conftest's literal `collect_ignore` names, which are the rules collection
  applies here.
- **Durations.** It restores each interpreter's newest timing record
  (`rigor.test-timings.v2`) from the Actions cache and validates it as on save.
  The record is checked against its cache key, and the plan binds the record's
  digest and key.
- **Fallback.** An interpreter whose record the cache evicted uses the newest
  record of another interpreter, and the job says which.
- **Assignment.** Whole modules go longest first to the least loaded partition.
  A module with no record counts at the median, and a recorded module that no
  longer exists drops out. With no usable record, the plan is an even split by
  path, announced as a notice.
- **Matrix.** The plan job proves that the test job's matrix runs exactly the
  planned interpreters, on the machines that share the planned partitions.
- **Growth.** It warns when a partition is projected past 12 minutes (the job's
  limit is 60), with the partition count that would fit and any module that
  alone passes the target.

The durations are scheduling advice, never an allowlist.

The workflow invokes `python -m tools.run_test_shard --index 0 --count 4 --together 4`
for each machine from zero through three, with `--random-order-seed` and the number of the
run. Machine 3 runs the partitions 3, 7, 11 and 15, each in a process of its own, and every
line of output begins with the number of its partition. Without `--together` the two numbers
name one partition and their complete count.
A test that takes more than ten minutes goes on, and the log then shows the line at which it
stands.
This launcher requires the GitHub repository, run, attempt and head identity. It refuses existing output at `.rigor-test-shard/shard-<index>`
and activates the partition plugin only on its actual pytest command. Child
pytest invocations retain their own arguments. Filters, collect-only and early
termination cannot produce a successful shard.

A successful receipt requires actual process exit zero after finalisation,
complete setup/call/teardown observations for the selected cases, matching
JUnit counts and usable branch coverage. Existing skip and expected-failure
semantics remain valid. The receipt binds the exact command, full Python
version, source/configuration bytes, ordered collection, index/count and hashes
of retained observations, JUnit and the raw `.coverage` database. A provisional
observation file alone is never success evidence.

Native profiles select the C tracer explicitly so that per-test dynamic
contexts remain available on newer Python interpreters. Coverage.py's
sys.monitoring core does not support those contexts; its
[context warning](https://coverage.readthedocs.io/en/7.17.2/messages.html#warning-no-sysmon-context)
means that attribution may be incomplete. Keep subprocess branch measurement
and separate ordinary/primary databases enabled. A successful test process
with incomplete context attribution does not qualify that attribution.

Each partition reads its interpreter's plan from `.rigor-test-shard-plan/`. Its
observations (schema version 4) name the plan's SHA-256. A collected module the
plan does not name stops the partition before any test runs. The receipt (schema
version 3) also records the partition's wall time.

The union reads the same plan and refuses observations that name another plan,
or a selection other than the plan's. A planned module that collects nothing on
one interpreter, for example after a module-level `importorskip`, is reported as
a notice, not refused. Native file runs read no plan; their observations say so.

The plan artifact belongs to the run, not to an attempt. That alone does not let
a failed-job-only rerun finish: each partition's evidence is named per attempt,
and the union reads the current attempt only, so rerun the whole workflow. After
a successful push
to `main` only, a `shard-timings` job turns each interpreter's retained JUnit
cases, selections and receipts into that interpreter's next timing record. It
saves the record under a run-and-attempt key; pull requests read records but
never write them. Each JUnit class is given to the one module whose dotted path
it starts with, so a test class generated at import time is counted with its
module. The job reports each partition's wall time beside the sum of its test
times. The gap is import and collection time, which test times miss. A record
that does not add up fails the job visibly.

Each interpreter's union job downloads only artifacts from the same run attempt.
`python -m tools.combine_test_shards --directory test-shards --count 16`, with the same
`--random-order-seed`, requires exactly `shard-0` through `shard-15`, validates every input and refuses missing,
corrupt, incomplete or mismatched evidence. Failed-job-only reruns cannot reuse
successful partitions from an earlier attempt; rerun the complete workflow.
The raw databases remain available after combining. Existing subprocess
measurement and checkout/installed-package path aliases apply to the union.

The complete union must reach the existing 98% package threshold and 100%
native-dispatch threshold on **every** advertised interpreter. A partial shard
has no independent package coverage threshold. Python 3.12 alone exports the
original `coverage-python-3.12` artifact with exactly `coverage.xml`, which the
separate coverage workflow publishes through OIDC with search disabled and
upload errors fatal.

The protected `quality`, `distribution`, `coverage` and five interpreter check
names are strict top-level aggregates. They accept only success of their complete
execution categories; failure, cancellation, skipping or an absent result fails
the aggregate. The final CI gate additionally requires every aggregate. The
versioned workflow inventory and source guard check both execution jobs and the
complete caller graph. The quality workflow tests the partition infrastructure
and its owning tests with whole-file statement and branch coverage of 100%.

On pushes to `main` and pull requests targeting `main`, the required CI gate
owns the complete editor check through the supported editor host profiles.
The separate Pre-commit workflow still runs its repository hooks on every
tracked file. A manual Pre-commit dispatch or a pull request into another
branch runs the same editor host matrix within the Pre-commit workflow,
including its Windows native build and artifact consumer. Local Git commits
run `make editor-check` through the editor hook. The workflow source guard
binds the standalone editor job to the same reviewed workflow and trigger
condition.

An independent quality step exercises the fixed context resolver and retained
source lifetimes. It measures the complete resolver and both owning test files
at 100% statement and branch coverage, including all supported context formats,
the separate component/corpus parser domains and reference-budget refusal.
Keeping its coverage process separate preserves the documentation renderer's
native dependency initialisation. The source guard rejects removal, duplication,
conditional execution, a lower threshold or a reduced measured owner set.

## Random order

Each partition runs its modules, and the tests within each module, in the order that
`pytest-randomly` makes from the number of the workflow run. A test that passes only after
another one fails here sooner or later. All partitions of an interpreter collect in the same
order, the command in each receipt names the seed, and the union refuses a partition with
another one. The plugin changes the order alone: no test gets a seeded generator from it.
Without a seed, the partitions run in the order of the files.

To repeat the order of a failed run, install `requirements/random-order.txt` with
`--require-hashes` and give pytest the number from the address of the run:

```bash
python -m pytest tests/test_cli.py --randomly-seed=51500268987 --randomly-dont-reset-seed
```

The Windows and macOS jobs run in the order of the files. Their command switches the plugin off,
so an environment that holds it gives the same order.

The unit tests of the editor run in a random order too, on every system and before each commit.
The runner of Node changes the order of the files and of the tests in each file, and prints
`Randomized test order seed` with the number. To repeat an order, give it that number in
`editors/vscode`, after `npm run compile`:

```bash
node --experimental-test-module-mocks --test --test-random-seed=2881004673 out/test/unit/*.test.js
```

## Declared types at run time

The job `test-types` runs every partition a second time on Python 3.12, with
[Typeguard](https://typeguard.readthedocs.io/) over the package. It compares each argument,
each result and each assigned value with its annotation, every item of a collection included.
A wrong type fails the test that reached it. A type checker reads the code and cannot see a
wrong value that comes from a parser or a cast. An annotation that Typeguard cannot check
fails the run too. The job measures no coverage, because Typeguard changes the modules of the
package while they are imported.

Some tests pass a wrong type on purpose, to show that the package refuses it by itself. They
make the call inside `invalid_arguments` from `tests/invalid_arguments.py`, with the module and
the name of each wrong argument. The call then goes on to the package's own check. An argument
that is wrong without being named still fails the test, and so does a named one that is right.

To repeat it for one file:

```bash
python -m pytest tests/test_source_provenance.py --typeguard-packages=rigor_foundry \
  --typeguard-collection-check-strategy=ALL_ITEMS
```

A list that a long loop fills is extended with `extend` and not with `+=`. After each
assignment Typeguard reads the whole list again, so `+=` takes quadratic time there.

## Interpreters for the sealed second-output tests

The tests of the sealed second-output channel, and of `import-sarif --execute`
that uses it, need a Linux CPython built with the memory file seal constants
(`fcntl.F_SEAL_*`), such as a distribution or python.org build. The hosted
Linux jobs use such interpreters. uv's standalone CPython builds lack the
constants, so on them those tests fail with `channel-unavailable` instead of
being skipped. The package, its CLI and every other command still import and
run there.

## Pinned strace for race-point tests

Some guards refuse a file that changes between their check and their use.

**How the tests reach that window.** They run the real product in a child under
strace, which holds the child on leaving one chosen system call.
`tests/syscall_stop.py` waits until the child stays in tracing stop, makes a
real filesystem change, and continues it with `SIGCONT`. Nothing in the child is
replaced; only the moment is chosen.

**How the test shards get strace.**

- Each `test` shard installs strace from Ubuntu's own pool with
  `tools/install_strace.py`: Ubuntu noble's `strace` 6.8-0ubuntu2, verified by
  size and SHA-256. After `dpkg -i`, the step checks the installed executable's
  digest.
- Its dependency `libunwind8` is retained from a pin only when `dpkg-query`
  finds it missing. Every other dependency must already be installed, so the
  pinned set stays closed.
- The job sets `RIGOR_REQUIRE_STRACE=1`. A shard without strace therefore fails,
  where elsewhere these tests are skipped.

## Workflows, shell scripts and container definitions

`python -m tools.check_shell_and_containers` (or `make lint-shell`) runs the pinned
Actionlint 1.7.12, ShellCheck 0.12.0 and Hadolint 2.19.0 over the repository.

- Actionlint reads every workflow file and passes its shell steps to that ShellCheck.
- ShellCheck reads every shell script, found by its suffix or its interpreter line,
  and the `sh`, `bash`, `dash` and `ksh` steps of the composite actions, also when
  `shell` is a template such as `bash -e {0}`. Actionlint does not read these steps.
- PowerShell (`pwsh`) and Python steps are left out, because ShellCheck cannot read
  them. A step in any other shell fails the check.
- Hadolint reads every file named like a Dockerfile or a Containerfile.
- All three report every severity. Configuration files, option variables such as
  `SHELLCHECK_OPTS`, and Hadolint's inline ignore comments have no effect, and an
  executable with another digest is refused.
- An inline `# shellcheck` directive fails the check, in a script, an action step or a
  workflow step, because ShellCheck has no option to ignore it.
- A repository without a workflow, a shell script or a container definition fails, so
  the check never passes over an empty list.

The quality workflow runs the check, and the test shards install the same executables
for their tests. `tools/lint_executables.py` holds the release addresses and digests.
To install them locally:

```bash
for name in actionlint shellcheck hadolint lychee taplo vale axe.min.js; do
  curl --proto '=https' --tlsv1.2 --fail --location --output "$name.download" \
    "$(python -m tools.lint_executables url "$name")"
  python -m tools.lint_executables install "$name" --download "$name.download"
done
```

## YAML, Markdown and TOML formats

`python -m tools.check_text_formats` (or `make lint-formats`) checks every YAML,
Markdown and TOML file in the repository.

- yamllint and PyMarkdown come from the hash-locked environment, and Taplo 0.10.0 is
  pinned in `tools/lint_executables.py` like ShellCheck and Hadolint. The Taplo release
  has no published digest or signature, so its pin is trust on first use.
- The policies are `.yamllint.yaml`, `.pymarkdown.yaml` and `.taplo.toml` at the
  repository root, each with the reason for every rule it relaxes.
- A settings file beside a checked file, an option variable or an inline comment has no
  effect, and an inline yamllint directive fails the check.
- A Markdown file whose suffix is not exactly `.md` fails, because PyMarkdown does not
  read it. TOML files are compared byte for byte, so other line ends than LF and a
  missing final newline fail too.
- A repository without a file of one of the three kinds fails.
- The pages under `docs/` are also held to the rules of Python-Markdown, which builds the
  site. A block inside a list has four spaces for each level, an item after a paragraph or
  a deeper block has an empty line before it, and a fence is never inside a list. Text in
  a code block that is made by indentation is not judged; the pages use fences.

To rewrite a TOML file in the accepted format, run
`taplo fmt --config .taplo.toml FILE`.

## Wording

`python -m tools.check_prose` reads every Markdown page with Vale 3.33.2. The rule in
`.vale/styles/House/PlainLanguage.yml` names phrases that say nothing. Code in a page is not
read, and a comment that switches Vale off fails the check.

## Mutation testing

Coverage shows that a test runs a line, and not that it would notice a mistake there. The
workflow `mutation.yml` changes the modules that decide about trust, one operator or
constant at a time, and runs the tests of the module after each change. It runs every week
and after a change of the tool, its targets, a module that it measures or the tests of one.

`tools/mutation_targets.toml` names each module, its tests and the floor: the smallest
accepted share of changes that a test notices. To run one target here:

```bash
python -m tools.mutation_gate --target trust
```

The tool works on exports of `HEAD`, so commit first; it changes nothing in the checkout.
Four changed modules are tested at a time.
It lists each change that no test noticed. Write a test for it, or explain in the targets
file why the module behaves the same with the change.

## Other dependency versions and ARM64

The locks hold one version of each dependency, while `pyproject.toml` allows a range. The
workflow `compatibility.yml` installs the built package with all extras in three lanes, every
week and after a change of the declared dependencies:

- `lowest` takes the lowest version of each direct dependency that `pyproject.toml` declares;
- `canary` takes the newest version of every dependency that exists on that day;
- `arm64` does the same on an ARM64 machine.

`python -m tools.dependent_tests` chooses the tests: every file that imports a module of the
package which itself imports another distribution. They run against the installed package.
To run a lane here, with `uv` on the path and in an activated environment or without one:

```bash
bash tools/run_compatibility_lane.sh lowest-direct /tmp/lowest
```

The job `next-python` of the same workflow looks at CPython 3.16, which is still a prerelease.
`cryptography` cannot be installed there yet, because its dependency `cffi` does not build. The
job therefore runs the tests of the package twice without it, on 3.15 and on 3.16, and fails only
for a test that passes on 3.15 and not on 3.16. A test that needs `cryptography` passes on
neither, and the log counts it. To run it here, with both versions installed:

```bash
bash tools/run_next_python_lane.sh /tmp/next-python python3.16 python3.15
```

## Development container

The workflow `devcontainer.yml` builds the image of `.devcontainer`, sets it up with the
command that an editor runs and calls `make lint typecheck` in it. It runs every week and
after a change of the locks, the Makefile or the container. To run it here:

```bash
docker build --tag rigor-foundry:devcontainer .devcontainer
bash tools/devcontainer_smoke.sh rigor-foundry:devcontainer
```

## Accessibility

`python -m tools.check_accessibility` loads every page of the built site in Chrome and asks
axe-core 4.14.1 for violations of WCAG 2.2 A and AA. The documentation workflow runs it
before the site is published.

- A violation of any impact fails the check.
- No host name can be resolved, and a page that asks for something from another site fails.
- A page with two planted faults comes first, so a browser that reports nothing cannot pass.

To run it here, build the site with `make docs-build` first.

## Documented Python examples

`python -m tools.check_doc_examples` holds every example to the code:

- The examples of one page are one program. It runs in a new repository with one committed
  source file.
- A page may read values that only the calling application has. `tools/doc_examples.toml`
  declares their types, and mypy checks such a page instead of running it.
- The examples in docstrings run through `pytest --doctest-modules`.

## Links

`python -m tools.check_links` checks the links of every Markdown page with Lychee 0.24.2.

- A link to a file of the repository needs the file, and its heading where the link names
  one. A link to this repository on GitHub's `main` is read as the file of the checkout.
- The quality workflow and the local preflight run it. Nothing leaves the machine.
- The workflow `links.yml` runs it every week with `--online`, which also asks the
  addresses of other sites. An answer of 403 or 429 is accepted, because some sites refuse
  programs.
- A `lychee.toml` or a `.lycheeignore` in the repository has no effect, and a page that
  Lychee does not read fails the check.

## Proofs in Lean

`make proofs` builds the models in `formal/lean`, replays them through Lean's kernel, checks
their axioms and computes the table of answers again. The workflow `formal.yml` runs it for
every push with the release that `tools/lean_release.py` pins by its SHA-256. Then
`make proof-mutants` changes the definitions of the models in one place at a time, and a proof
or the table has to fail. At last `python3 -m unittest tests/test_lean_mutation_gate.py` changes
small models and compares each verdict of that gate with what Lean says; the other tests leave
this file out, because they run without Lean. They hold the package to the table on every
machine. See
[Formal verification](formal-verification.md).

## Security Insights schema

`SECURITY-INSIGHTS.yml` is checked twice.

- **Quality workflow.** The step "Security Insights schema (pinned CUE)" installs
  CUE 0.18.1 with `tools/install_cue.py`, fetches the v2.2.0 `schema.cue` by its
  exact commit URL and checks its SHA-256, then runs
  `python3 -m tools.check_security_insights check`. That runs
  `cue vet -d '#SecurityInsights'`: the schema holds only definitions, so vetting
  without the root definition would accept almost any document.
- **Test shards.** They install the same CUE, fetch the same schema into
  `RIGOR_SECURITY_INSIGHTS_SCHEMA_PATH`, and run `tests/test_security_insights.py`.
  The tests check the document against the schema and against the repository
  files its values rest on.

Locally, run `python -m tools.install_cue`, fetch the schema with
`python -m tools.check_security_insights url` and `sha256`, and set
`RIGOR_SECURITY_INSIGHTS_SCHEMA_PATH` to the verified copy.

## Downloads of pinned tools

A transfer that fails is tried again before a job fails, because a hosted run has to be
repeated as a whole.

- **Installers.** The `tools/install_*.py` programs fetch through
  `tools/pinned_download.py`. It makes five attempts and waits 2, 4, 8 and 16 seconds
  between them, with one line on standard error for each. It repeats a refused, reset or
  timed-out connection, a body that ends early, an HTTP 429 and an HTTP 5xx.
- **`Retry-After`.** A longer wait that the server asks for replaces the own one, up to
  the time limit of the asset, 30 seconds. An HTTP 429 that asks for more is final.
- **What is final.** Every other HTTP 4xx, a wrong size and a failure to write end the
  download at once. So does an address outside the asset's own HTTPS hosts, before any
  connection to it. The installer then compares the digest.
- **curl in steps.** Every curl call of a workflow or composite action carries
  `--retry 5 --retry-all-errors`, `--connect-timeout` and `--max-time`. curl repeats every
  failure this way, an HTTP 404 included. `--retry` alone would not repeat a reset
  connection.
- **Guard.** `python -m tools.check_action_pins` refuses a step whose curl call lacks one
  of these options. The rule is in `tools/workflow_downloads.py`. It leaves out only the
  `install-editor-host` action, which has its own loop.

`tests/test_pinned_download.py` and `tests/test_workflow_downloads.py` use a loopback
HTTPS origin that resets, cuts or refuses real transfers. `tests/test_installer_downloads.py`
runs the installers against their unchanged addresses through a local proxy and gives them
other bytes, which they have to refuse.

## Editor host download

The `install-editor-host` action downloads the pinned VS Code archive in its own
step, then checks its SHA-256 before anything is installed.

- Each attempt is a whole new transfer into a removed file, never a resume.
- A transport failure or an HTTP 5xx is tried again, three attempts at most,
  with one line on standard error per retry. On Linux these are curl exits 6, 7,
  18, 28, 35, 52 and 56, over HTTP/1.1. On Windows they are PowerShell's
  transport, socket, timeout and wrapped input/output errors.
- An HTTP 4xx, a digest mismatch and every other failure are final.
- One attempt may take `download-timeout-seconds` (default 120). The retry waits
  `download-retry-seconds` (default 5).

`tests/test_install_editor_host.py` runs both committed step scripts, under bash
and under pwsh. A loopback HTTPS origin with a throwaway certificate cuts,
resets, empties and stalls real transfers, and answers 503 and 404. Other cases
reset the TLS handshake, refuse the connection or fail to resolve. The `test`
job sets `RIGOR_REQUIRE_PWSH=1`, so a runner without pwsh fails these tests
instead of skipping them.

## Full-size SARIF run

The import profile's launcher caps every file the tool writes just above the
32 MiB SARIF limit. One test makes Semgrep's real SARIF larger than that cap and
checks that the run fails instead of binding a cut report. It takes tens of
seconds, so it runs only where `RIGOR_REQUIRE_FULL_SIZE_SARIF=1` is set. The
`test` job sets it, and the CI workflow guard refuses the job without it.
