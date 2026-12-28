# Validation

Fixed-vulnerability advisory validation covers the strict optional policy transition,
append-only advisory revision chains, CR001–CR006 over real Git and ignored
storage, campaign replay, externally keyed Ed25519 pack emission, the complete
CRA compliance-map template, EffectiveProfileLock binding, and
ControlAssessment `needs-evidence` behaviour. The ignored-state owner also
tests deterministic directory manifests, non-UTF-8-safe path encoding,
symlink/special-file rejection, finite resource limits, exact content drift,
and mutation between the first snapshot and locked CRA replay. New CRA modules
require direct 100% statement and branch coverage. Hosted CI remains the
authority for the full supported Python, packaging, documentation, security,
fuzz, and container matrix.

Local development is deliberately resource-bounded. Run the static checks and
the focused test file that owns the changed production surface:

```bash
make lint
make typecheck
make bandit
make audit
make test-file TEST=tests/test_name.py
```

The editor has a separate native owner boundary. `make editor-check` executes
typed ESLint, Prettier, both strict TypeScript projects including SDK types,
validated TypeDoc and complete unit tests. The commit hook runs the same
target. Full `make preflight` also runs `make editor-coverage`, which measures
the full check and the actual single-folder and multi-root Extension Development Hosts with a per-file 100%
statement, branch, function and line requirement for all production editor
modules, scripts and tool configurations. Use `xvfb-run -a make preflight` on
headless Linux. Fast Make preflight includes native checks and unit tests.
Both preflights run every static check of the hosted quality job, with the arguments of
its workflow. A hosted command that `tools/hosted_checks.py` neither runs nor excludes
with a reason stops them. `python -m tools.install_typos` installs the pinned Typos, and
[CI testing](ci-testing.md#workflows-shell-scripts-and-container-definitions) shows how
to install the linters.
Full Python preflight builds the documentation and validates a fresh wheel and
source distribution in a temporary directory using the distribution CI checks.
Make adds Node and VS Code verification. See
[editor verification](vscode-integration.md#development-and-verification) for
the locked setup, host executable and retained failure evidence.

The exhaustive suite, aggregate branch-coverage threshold, Python 3.11–3.13
matrix, CodeQL, and OpenSSF Scorecard remain remote gates. A release-candidate
local closeout may additionally run the hash-locked dependency audit, Semgrep,
package installation smoke, hardened container smoke, and strict documentation
build; those local results do not replace the corresponding remote evidence.

Each exact supported Python version has eight Linux test shards plus Windows
and macOS native profiles. The complete interpreter union validates source,
Git revision, run ID, attempt, parent/subtest outcomes, JUnit and raw branch
databases before applying the package-wide 98% and native-dispatch 100% gates.
Python 3.12 also requires every complete native backend and maintained-test
owner to reach 100% statements and branches. Native tooling has its own whole
source/test-file gate. Local qualification retains its actual local venue;
hosted admission requires the matching GitHub run.

Git provenance verification is not qualified on macOS: the macOS native profile
does not run the installed dependency provenance tests. The macOS native profile
runs the Windows native test inventory, of which only the refusal and argument
checks run on macOS, and one macOS test that pins this limitation: the default
Git trust roots start at `/usr/bin`, whose multi-link developer-tools Git stub
the single-link rule refuses. It qualifies no other macOS behaviour.

Offline CRA reporting has dedicated model, timeline, payload, storage, and CLI owners. The
focused set covers all vulnerability/incident stage partitions, exact UTC and
deadline boundaries, end-of-month clamping, revision-chain persistence,
receipt and skip binding, stale unverified drafts, deterministic payload bytes,
real Git-ignored append-only storage, crash replay, filename and payload digest
mutation, symbolic and hard links, cross-wired records, every public command,
exit codes, and a static no-network import guard. Every new CRA production
module is required to retain direct 100% statement and branch coverage.

Offline verification has dedicated key-policy, bundle-model, result, engine,
and subprocess-CLI owners. The focused set uses real Ed25519 signatures and
covers all four evidence kinds, content and container tampering, cross-domain
replay, fabricated signatures, unknown/not-yet-valid/revoked/expired keys,
historical key validity, report and review expiry, contradictory review
binding, transitive model-alias collapse, explicit unavailable evidence,
aggregate status precedence, unsafe links, concurrent file-identity drift,
oversized input, installed-style stdout/output behaviour, and deterministic
replay. Every offline-verification production owner retains direct 100% statement and branch
coverage.

Property assurance uses the hash-locked Hypothesis dependency through public
production APIs. Dedicated owners cover strict protocol parsing, canonical
serialisation and digests, bounded condition evaluation, repository-relative
path confinement, digest-dependency graph validation, and rule-registry
invariants. Each strategy has bounded examples and no timing deadline. A found
counterexample must be reduced to a named deterministic regression before the
fix is accepted; generated examples supplement those regressions rather than
serving as generic coverage input. Tests must not call private production
helpers or replace production results with mocks.

Strict-parser properties cover repository policy plus representative nested
and top-level project intent, project profile, evidence contract, control
definition, and work-task records. Every top-level field is mandatory and an
unknown field fails before digest comparison. Condition schema 1.1 is the
bool-safe evaluator contract; schema 1.0 expressions are rejected rather than
silently reinterpreted.

Every other JSON record also refuses a field that its schema does not have, in each of
its parts, and the message names the field. Such a field is a misspelt name, whose default
would hold without a word, or a text that no digest covers. The records are the policy's
audit domains and native commands, reviews and their documents, trust stores, Git trust
policies, effective profiles, assessments, campaigns, claims, execution records, compliance
maps, the adapter catalogue and the language matrix. An edge of a campaign and an assisted
review also refuse recorded digests that differ from their content.

The quality job also scans the clean checkout with
`rigor-foundry-policy.json`, runs every full-scope native control in observe
mode, and retains the report, Markdown rendering, and gate record for 30 days.
Observe mode preserves candidate evidence without misrepresenting static
signals as reviewed defect verdicts.

Distribution CI also creates a separate real Git adopter, runs the composite
Action with new ignored report paths, and installs the published system
pre-commit hook from the exact checked-out commit through the hash-locked wheel.
It requires all three resulting JSON
artifacts to be non-empty. This verifies installation and wiring, not domain
completeness or remediation authority.

Built-in adapter-profile owners execute real Semgrep, Trivy, and OSV-Scanner binaries through
the public descriptor-bound Bubblewrap boundary. They cover strict policy and
output schemas, clean/findings/partial/unavailable relations, tracked-only
snapshot construction, linked/oversized/dirty/drifting inputs, durable campaign
round trips, missing executables or OSV database archives, and exact
version/config/database/input/output identity. The OSV database owner has 100%
statement and branch coverage, including manifest, link, ZIP-bound, mutation,
and projection-cleanup failures. CI installs OSV-Scanner, Trivy, Typos, Buildx,
Bubblewrap, and the CodeQL bundle
only after their pinned manifest and final-asset identities are verified.
Digest-bound local Docker actions cover Scorecard and PyPI publication. The
focused benchmark records non-isolated wall time
for all three profiles; it is evidence about orchestration overhead, not a
throughput or cross-language implementation claim.

The focused SARIF owner scans real Git repositories and exercises the public
API and subprocess CLI. It covers every review-state mapping, exact anchors,
stable identifiers, URI encoding, fail-closed invalid reviews, deterministic
round trips, and 100% branch-aware isolated exporter coverage. Distribution CI
also scans and exports through the installed wheel outside the checkout, then
validates the result against the SHA-256-pinned official OASIS Errata 01 schema.

Rule-maturity validation has dedicated protocol and CLI owners. The protocol
owner reaches 100% statement and branch coverage across threshold validation,
source-bound evidence, conservative median and nearest-rank p90 calculations,
finite probation reasons, complete-pack assessment, strict parsing, duplicate
rejection, and digest recomputation. The CLI owner scans a real Git repository,
builds and adjudicates a real review ledger, evaluates an explicit case
manifest, and proves that ratchet requires the exact repository-bound maturity artifact while
keeping probationary candidates visible and non-blocking.

Candidate anchors have a dedicated real-repository contract. The focused owner
tests cover clean, unstaged, and staged-plus-unstaged bytes; text, binary,
non-UTF-8, symlink, oversized, missing, and gitlink paths; SHA-1 and SHA-256
repositories; alternate policy discovery; inclusive AST spans; negative-search
tree anchors; bounded large-member evidence; strict schema parsing; report
round trips; concurrent oversized-file mutation rejection through public
inventory and scan APIs; dangling-symlink rejection; deleted registered-owner
tree anchoring; and anchor drift rejection. The candidate-anchor module must
retain at least 95% branch-aware isolated coverage.

Module-size governance is checked against the real repository inventory. The
registered path sequence must be sorted and unique, equal the complete current
large-owner candidate set, and produce no missing, invalid, incomplete, or
line-drift candidate. This makes dependency/reassessment evidence durable
without misrepresenting a line-count signal as an automatic GodFile verdict.

Language-capability tests assert the exact scope, responsibility, and polyglot
suffix projections; dependency parser and resolution order; nested and
overlapping roots; prefix-collision rejection; case-normalised test naming;
polyglot-only plural native tests; and resolved filesystem containment. A real
multi-language Git fixture pins the complete `(rule_id, path, candidate_id)`
tuple digest captured before registry wiring, preventing a classifier refactor
from silently changing candidate identity. YAML remains scope-only and Python
never enters non-Python ownership analysis.

The Git provenance owner tests use real executable files and temporary Git
repositories. They cover fixed-root selection under hostile `PATH`, symlinked
roots and executables, post-capture replacement, unsupported versions, durable
report/campaign binding, filesystem-monitor suppression, reserved hook-path
rejection, CLI configuration, and campaign divergence. These focused tests do
not replace the hosted Python-version matrix.

External source-provenance tests use real retained files through no-follow,
single-link stable reads. They cover advisory, version, standard, and digest
claims; duplicate JSON keys; JSON Pointer escapes and arrays; policy, URI,
capture, freshness, verified-value type, digest-recomputed cross-record
contradictions, and digest divergence; CLI capture-to-verification; public
imports; and normative digest propagation. The distribution job builds a wheel,
installs it into a fresh virtual environment, changes into a temporary directory
outside the checkout, and executes the installed `rigor source-capture` then
`rigor source-verify` console-script boundary against real retained bytes.

Security-sensitive tests must exercise public APIs with real processes,
filesystems, and installed platform surfaces. The quality job runs
`rigor residuals-check --root .` to reject private production-helper calls,
`object.__new__` construction, monkeypatched production internals, stale source
bindings, missing public regressions, and expired residual reviews. Classified
race, platform, and runtime-invariant residuals remain visible debt and receive
no coverage credit.

Ignored-inventory validation uses real temporary Git repositories. The focused
owner test covers strict declarations, tracked and nonignored rejection,
regular files, directories, missing paths, final symlinks, unsafe symlinked
parents, report round trips, sentinel non-disclosure, and five deterministic
inotify-synchronised concurrent-mutation runs. Campaign and promotion tests
prove ignored-state drift is rejected before attestation or TODO mutation.

Campaign identity tests cover strict provider, exact-model, correlation-family,
and operator schemas plus transitive same-family or exact-model witness
collapse. Comparison parser regressions recompute witness and comparison
digests after introducing cross-component family or exact-model overlap and
prove that the durable record still fails closed.
Workflow, comparison, storage, promotion, and installed-CLI tests use real
repositories and durable records to prove cross-model eligibility, same-family
rejection, operator separation, exact report/review membership, replay and
tamper rejection, storage-link safety, and concurrent tracked mutation
rejection.
Campaign storage tests also reject symlinked run directories, linked
attestations, hard-linked reports and reviews, and symlinked campaign-parent
components through the public durable-loading APIs.

## Private inputs at build boundaries

Keep local evidence, project memory, operator rules and credentials outside
public inputs. The tracked Git rules exclude these paths in a fresh clone
and admit only the public root `.env.example` template.
Build releases from the reviewed Git revision. The Docker
context and VSIX selectors also exclude local environment files, agent
instructions and private data trees at nested paths. Docker admits the
public root `.env.example` template. MkDocs excludes the private inputs from
both rendered pages and its search index.

Qualify exclusion with synthetic markers in disposable build inputs. Check the
Git index and source archive, the Docker context and image layers, the rendered
site and search index, and the Python and editor archives. Check that the
public CLI, site and editor entry points still reach their artifacts.

## Pre-release SBOM

The SBOM workflow runs on pull requests that change its inventory inputs
and can be dispatched for a branch before release. Each run produces an
Actions artifact containing three CycloneDX JSON documents, the checkout
commit in `SOURCE_COMMIT`, and a `SHA256SUMS` manifest. Run
`sha256sum --check SHA256SUMS` from the extracted artifact to check its files.

The Python documents cover the RigorFoundry wheel installed in fresh
Python 3.12.16 Linux x64 environments. One uses the base runtime lock and
the other uses the lock for the optional provenance extra. The SBOM
generator and build tools are installed in a separate environment.
The editor document inventories the production npm lock graph, including
its platform-specific optional bindings. It describes the lock, which can
contain bindings for multiple targets, while installed VSIX and container
artifacts require their own inventory evidence.

## Hosted checks before a release

Nothing is built for a version tag before the first job of `release.yml` has passed. The job
reads the check runs of the tagged commit from GitHub and hands them to
`tools/check_commit_checks.py`. One check speaks for each workflow that runs on every push to
`main`:

| Check | Workflow |
| --- | --- |
| `CI gate` | `ci.yml` |
| `security-gate` | `security.yml` |
| `analyse` | `codeql.yml` |
| `atheris` | `fuzz.yml` |
| `build` | `docs.yml` |
| `hooks` | `pre-commit.yml` |
| `lean` | `formal.yml` |
| `smoke` | `docker.yml` |

The first two judge every other job of their workflow. `code-scanning.yml` and
`scorecard.yml` are not asked, because they hand a report to GitHub and judge no commit. A
workflow that runs only for some paths or on a schedule may have no run for a commit, so it is
not asked either.

- Each check has to be a job of GitHub Actions for exactly this commit, and its newest run has
  to have the conclusion `success`. A check that is missing, still runs, was skipped or ended
  in any other way stops the release. So does an answer that holds fewer check runs than
  GitHub counts.
- A version tag starts none of these workflows again. A new run on the tagged commit would not
  have ended when the first job of the release asks for it.
- A newer push to `main` cancels most checks of the commit before it that still run. Run them
  again before you tag that commit.
- When the tag came too early, wait for the checks and run the failed jobs of the release
  again.

The same job fails with a message when somebody other than the owner pushed the tag, or when
the workflow was started from a branch. The publications to PyPI and to the container registry
do the same for a release that somebody else published.

## Tagged release assets

The release assembly workflow inventories the wheel installed with the base
runtime lock in a fresh Python 3.12.16 Linux x64 environment. Its
`rigor-foundry.cdx.json` uses CycloneDX 1.6 and describes that installation.
The pre-release workflow supplies the separate optional provenance inventory.

Releases after 1.0.0 name every component and the release itself by package URL, and they
carry `rigor-foundry-vex.cdx.json`, a CycloneDX 1.6 document of vulnerability statements
(VEX). It is made from a pip-audit report about exactly the components of the SBOM. For
each known vulnerability it says why the release is not affected, and an empty list says
that none was known on the day of the build. A new one needs a reviewed entry in
`.github/vex-analyses.json`:

```json
{
  "analyses": [
    {
      "id": "CVE-2099-0001",
      "component": "pyyaml",
      "state": "not_affected",
      "justification": "code_not_reachable",
      "detail": "Only the safe loader is used."
    }
  ]
}
```

`state` is `not_affected` with a CycloneDX justification, `false_positive`, `resolved` or
`resolved_with_pedigree`, the last three without one. A vulnerability without an entry stops
the release, and so does an entry for which nothing is reported any more.

Releases after 1.0.0 also carry `rigor-foundry-cle.json`, a lifecycle document of the
Common Lifecycle Enumeration 1.0.0 (ECMA-428). It names the version and the day of its
release, and it ends the support of every earlier version on that day, as
[SECURITY.md](https://github.com/anulum/rigor-foundry/blob/main/SECURITY.md#supported-versions)
says.

A release that fixes a vulnerability of RigorFoundry itself also carries
`rigor-foundry-ghsa-….json`, one CSAF 2.0 document for each advisory. It names the
affected and the fixed versions, the CVSS v3.1 and v4.0 scores and the decision of CISA's
SSVC table. It is made from the reviewed register `.github/security-advisories.json`, which
is empty as long as there is no advisory. An entry has these fields:

```json
{
  "advisories": [
    {
      "id": "GHSA-2345-6789-cfgh",
      "cve": null,
      "title": "An invented fault for this page",
      "description": "A crafted archive could make the scanner read another folder.",
      "cwe": {"id": "CWE-22", "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"},
      "introduced": "1.0.0",
      "fixed": "1.1.0",
      "cvss_v3": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
      "cvss_v4": {
        "vector": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "score": 6.7
      },
      "cvss_v4_threat": null,
      "ssvc": {
        "exploitation": "none",
        "automatable": "no",
        "technical_impact": "partial",
        "mission_wellbeing": "low"
      },
      "workaround": null,
      "acknowledgments": []
    }
  ]
}
```

The CVSS v4.0 score comes from the calculator of FIRST. `cvss_v4_threat` is needed when the
fault is exploited, and only then. A wrong entry stops the release.

`rigor-foundry-ro-crate-metadata.json` describes all these files for machines as an
RO-Crate 1.3: what each file is, its download address, its size, its digest and the two
licences. A file that the build does not know stops the release.

Download the files that you need, `SOURCE_COMMIT` and `SHA256SUMS` into the same directory.
Run `sha256sum --strict --ignore-missing --check SHA256SUMS` there: it names each file that
it compared and passes over those that you did not download. Then compare `SOURCE_COMMIT`
with the expected release commit.

Releases after 1.0.0 also carry `rigor-foundry-<tag>-provenance.sigstore.json`, one
signed SLSA provenance for every other file of the release, `SHA256SUMS` included. Check
each file with the GitHub CLI and the commit that you expect:

```bash
gh attestation verify rigor_foundry-1.1.0-py3-none-any.whl --repo anulum/rigor-foundry \
  --bundle rigor-foundry-v1.1.0-provenance.sigstore.json \
  --signer-workflow anulum/rigor-foundry/.github/workflows/build-release.yml \
  --signer-digest "$commit" --source-digest "$commit" \
  --source-ref refs/tags/v1.1.0 --deny-self-hosted-runners
```

The packages of these releases can be built again, byte for byte. Before the files are
signed, a second runner with another Python version builds the same commit, and
`tools/compare_release_payloads.sh` compares both packages. A difference stops the
release, and diffoscope then names the changed file in the record of the run. To build a
release yourself, check out its tag and use a new environment of Python 3.11, 3.12 or 3.13:

```bash
python -m pip install --require-hashes -r requirements/bootstrap.txt
python -m build --no-isolation --outdir rebuilt
python -m tools.check_distribution_metadata --prepare rebuilt/*.whl
(cd rebuilt && sha256sum -- *.whl *.tar.gz)
```

The two digests are the ones in `SHA256SUMS`. The folder, the time zone and the umask of
your machine do not change them.

## Reproducible container build

Run `make docker-smoke` against the locally built image. The container workflow
uses the same target with `DOCKER_SMOKE_IMAGE=rigor-foundry:ci`. Each invocation
creates and removes its own Git fixture under `TMPDIR` and scans it through a
read-only bind mount with networking disabled. Load the selected image before
running the smoke test.

For the Linux x64 image comparison, use the verified Buildx installer and the
same digest-pinned BuildKit image as the container workflow. The commit time
sets the OCI image timestamp. The OCI exporter normalises layer timestamps.
The Dockerfile omits local install logs and caches, clears the locked service
account's password aging date and compiles Python modules with checked hashes.
The runtime lock is copied with mode `0644` so checkout and archive
permissions produce the same image layer.

From a clean checkout with a Docker daemon, create a dedicated builder and
export one image layout. Choose a writable location for the archive.

```bash
python3 -m tools.install_buildx
docker buildx create --name rigor-repro --driver docker-container \
  --driver-opt image=moby/buildkit@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
epoch="$(git log -1 --format=%ct)"
docker buildx build --builder rigor-repro --platform linux/amd64 --no-cache \
  --provenance=false --sbom=false --build-arg "SOURCE_DATE_EPOCH=$epoch" \
  --output type=oci,dest=rigor-foundry.oci.tar,rewrite-timestamp=true .
docker buildx rm rigor-repro
```

Compare manifest and layer digests from separate builders with the same source,
toolchain and inputs. The local image comparison excludes attestations. The
publication workflow produces its own provenance and SBOM.

## Signed container image

When a release is published, the container workflow builds `ghcr.io/anulum/rigor-foundry`
from its tag. It first requires the signed provenance that the release workflow made for this
tag and commit, so a release that somebody made by hand gets no image. It scans the image that
the registry holds and signs none with a known vulnerability of high severity that has a fix.

A separate job then signs the digest of the image with cosign and attests its provenance and
its SBOM. That job checks no source out and runs no code of the repository. The registry keeps
all three as referrers of the digest. Until then the image has no tag, and only this job gives
it one. A last job, which has no right to write, verifies the signature, and fails when one of
the three is missing or a tag names another image. An image without all three is not a finished
one.

A run that somebody starts by hand publishes nothing. When a publication failed, run its failed
jobs again.

The tag `latest` of the image names the newest published version. A release of an older line
that follows a newer one gets its own tags alone. When GitHub marks such a release as the
latest one, the workflow stops before it builds the image and names the command that repairs
the mark.

Take the digest of the image from the registry and check the signature and the two
attestations yourself:

```bash
image=ghcr.io/anulum/rigor-foundry
digest="$(docker buildx imagetools inspect "$image:v1.1.0" --format '{{.Manifest.Digest}}')"
cosign verify "$image@$digest" \
  --certificate-identity https://github.com/anulum/rigor-foundry/.github/workflows/docker.yml@refs/tags/v1.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$image@$digest" --repo anulum/rigor-foundry
gh attestation verify "oci://$image@$digest" --repo anulum/rigor-foundry \
  --predicate-type https://spdx.dev/Document/v2.3
```

`tools/check_image_referrers.py` lists the referrers of a digest and says what each of them
is. It verifies no signature. The container workflow runs it on every change as well, against
two registries of its own with a throwaway image and a throwaway key.

## Documentation of a release

The site of `main` changes with every push. Only a run for the newest commit of `main`
replaces it: a run for a tag or another branch, and an old run that is started again, fail
instead of publishing older pages. When a release is published, `docs.yml` builds
its pages once more from the tag, with mike, and keeps them under `releases/vX.Y.Z/`.

- The job that builds the pages may write nothing. It hands the new commits of the branch
  `gh-pages` over as a Git bundle.
- The job that may write installs nothing. `tools/docs_release_archive.py` refuses the
  bundle unless it adds exactly this release: a page of `main`, a page of an earlier
  release, a link in place of a file or another list of versions stops it.
- When the site changed in between, the job says so. Run the whole workflow again.
- A release that is there already is not built again.

## Release eligibility

Release eligibility additionally requires exact-version metadata, wheel and
source-distribution checks, hashes, SBOM evidence, signatures, provenance, an
independent audit, and explicit owner authorisation. The exact-tag guard uses
only the Python standard library and is tested through an isolated `python -S`
process, so release, container, and package-publication jobs can execute it
before installing the project package.

The guard requires a project table and a string version with three
dot-separated decimal components before comparing the exact `v`-prefixed tag.
It refuses missing, typed or non-release values even if their text matches the
tag. Dedicated tests retain the complete actual manifest while exercising API
findings and read/parse exceptions, then run the actual copied module with
normal Python and `python -S`. The CLI preserves exact-match, mismatch and
usage outcomes and reports unreadable or malformed manifests with fixed text
and a nonzero status.

Repository metadata consistency is checked separately by
`python -m tools.check_metadata`, enrolled in pre-commit and the composed audit.
The package version owner contains only an optional docstring and one assignment
of a string literal to the sole target `__version__`. Duplicate assignments,
other statements and computed values fail static validation without executing
the source. Dedicated tests use copied actual project, citation, archive,
licence and version files to check each identity relation. Real module processes
exercise valid metadata, duplicate-version drift, invalid Python/TOML/JSON and
missing-file failures. CLI output is fixed pass/fail status; trusted callers
can obtain detailed inconsistencies from `metadata_errors`.

Citation fields are read from parsed YAML with unique string field names and
string identity values. The owning tests retain the complete actual metadata
while introducing duplicate or escaped-equivalent names, invalid syntax,
multiple documents and incorrect root/key/value types. Equivalent YAML
comments, escapes, block strings, flow mappings and aliases retain identity.
Public API and real module processes verify refusal and fixed failure output;
full Citation File Format schema validation is outside this identity guard.

The built-wheel metadata guard runs in CI, tagged release assembly, and PyPI
publication. It checks the real wheel's name and version, requires a
version-matched installation command plus the public registry link, and rejects
status text that publication would contradict. Automated package publication
uses the repository owner actor; an explicitly confirmed owner-only dispatch is
available for recovery from the named tag or the repository default branch,
always checks out its fully qualified tag ref, and first verifies an existing
published GitHub Release. A job without any write permission rebuilds the wheel
and the source distribution and compares them byte for byte with the same-named
downloads from that release. Missing or different assets stop the publication. The
job with the publishing identity builds nothing. It downloads the release, checks
`SHA256SUMS`, and takes the two distributions only when the provenance beside them
names the build workflow of this repository, the tag's commit, the tag and a runner
that GitHub hosts. A release without that provenance, such as 1.0.0, is not published
again. Checkout credentials are not persisted. The PyPI environment normally admits only `v*` tags; default-branch
recovery uses a time-bounded `main` deployment policy that is removed after the
run. Required owner review remains active. See the repository
[validation matrix](https://github.com/anulum/rigor-foundry/blob/main/VALIDATION.md).

CI-facing repository guards and the composed self-audit print only fixed
pass/fail status, so their diagnostics cannot disclose credential-bearing
filenames, expose broken-link paths through tracebacks, or inject forged log
lines. Trusted in-process secret findings retain full SHA-256 path identifiers
without candidate values. Third-party analyser output follows the analyser's
own reporting contract.

## Workflow inventory and aggregate gate

The repository CI coordinator calls five reusable categories: quality, Python
tests, coverage publication, distribution integrations and VS Code.
The versioned workflow inventory assigns every executable job to one owner
and category. Existing contract tests inspect actual category sources rather
than expecting executable steps inside the coordinator.

The tools.check_ci_workflows module command validates inventory, source budgets,
same-revision calls, category dependencies and narrow permissions. The normal
action-pin guard also invokes it. Quality CI runs digest-verified Actionlint
and focused inventory tests at 100% coverage for both new owner modules.
The CI gate requires all five categories to succeed; cancelled, failed and
unexpectedly skipped results cannot pass. The original aggregate package
coverage floor remains 98%.

Hosted required checks need actual emitted check names and separate publication
validation. Local policy results establish source correctness, not a remote run.

Native Python evidence has separate ordinary and primary roles. Ordinary profiles
retain every product and constructor-owned test; the two reserved primary test
owners belong to the separately required Windows Python 3.12 acceptance job.
The ordinary union refuses primary-labelled receipts and databases naming
reserved owners or contexts before reading branch data. Schema-version-1 native
receipts are obsolete; no old mixed evidence is relabelled or clipped.

Native observation admission also requires the emitted scheduling strategy and
advisory duration snapshot to match the source-bound receipt identity. The
producer refuses publication after mismatched finalisation output, and the
consumer refuses changed observations even if their artifact digest was updated.
