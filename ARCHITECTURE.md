# Architecture

## System boundary

RigorFoundry is a local-first Python library and CLI. Its core input is a Git
repository path. The portable scanner does not require network access and does
not modify the audited repository.

The executable boundary is narrow:

```text
CLI/API
  -> Git inventory
  -> portable candidate collectors
  -> content-addressed report
  -> content-addressed report difference
  -> evidence review
  -> adjudicated rule maturity
  -> enforcement or explicit promotion
```

`tools/import_contracts.toml` holds the imports to this order. A later stage may import an
earlier one, never the reverse. The inventory imports no other stage, because every record
names the files that it is about.

Independent campaigns wrap this path with frozen inputs, per-run attestations,
append-only ignored storage, and disagreement comparison.

A separate provisional Python path inspects a proposed rule-chain candidate:
host-selected discovery/native captures and a signed semantic-review dependency
are matched to retained StandardPack v2 source bytes, typed pack signatures,
and a signed ProjectProfile v2 choice. Its result is read-only and explicitly
non-admissible. It does not replace the v1 desired-state resolver, select a
signed EffectiveProfileLock, or enter the active dispatch boundary. The
[candidate inspection contract](docs/rule-chain-candidate.md) describes its
inputs and refusal boundary.

A separate clause-semantics binding API rechecks dual signatures, complete
selected authority-clause references, an active project registry and fixed
mapping identities. Its supersession graph excludes vetoes and constraints and
refuses cycles. Preconditions require an exact retained owner-confirmation
source dependency. Native source and confirmation proofs remain integrity-only;
protected custody, actual effect applicability and final admission are separate
host obligations. See [canonical clause semantics](docs/clause-semantics.md).

The selected v2 chain composes a complete signed reviewer acceptance, retained
source spans, four exact signed successors and a resolver-signed effective
projection under a host state lease. The selected semantics lease nests that
chain with dual-signed reference binding, native human owner ratification and
current registry scope expansion; both leases repeat their checks after the
consumer. Protected providers pin selection and revocation custody. The interim
scope resolver refuses profiled layouts rather than guessing their paths.
Separate registry-root derivation and descriptor-backed extraction compare the
first atomic replacement's actual path, content count and fixed variant with
caller declarations. These provisional APIs provide read-only dependencies,
retaining no execution permit or handler and changing no stable CLI or v1 wire.

`selected_dispatch_applicability_v2` consumes the same held chain through the
semantics verifier's three-value `verified_context()`. It composes actual request
extraction with active admits, vetoes and fixed constraint evaluation, returning
only after closing checks. Journal rate contexts rescan real retained history
and validate each intent's original catalogue; shared descriptor I/O is independent
of permit accounting. See [selected dispatch applicability](docs/selected-dispatch-applicability.md).

`instruction_dispatch_permit_v2` independently binds an exact provisional v2.1
decision to an external Ed25519 signature. It separates the permit issuer from
all five chain roles by key ID and public bytes, rebuilding policies during
verification. Caller-selected UTC time bounds the window and issuer lifecycle;
clock authentication and host admission remain separate. See
[dispatch permit candidates](docs/dispatch-permit-candidates.md).

`permit_consumption_ledger_v2` independently supplies durable consumption of both
permit and single-use UUIDs through actual owner-only files and retained locks.
Its issued append lease verifies current custody and complete history before
mutation, refuses use after closure or a fork, and records at most one append
attempt. The binary replay/immutable records and descriptor I/O have separate
cohesive owners. Protected anchor selection, signature/expiry verification and
effect admission remain host duties. See [permit consumption](docs/permit-consumption-ledger.md).

The [permit anchor verification API](docs/permit-anchor-verification.md) binds ordinary selections
to complete ledger and journal histories under retained ordered locks. Immutable
recovery evidence is checked separately for canonical bytes, file custody and
its exact selected-chain commitments. Pending intents and final damage refuse
ordinary reads; authenticated destructive recovery remains a supervisor duty.

`sarif.py` is a read-only interchange boundary. It projects every candidate,
its exact blob/tree anchor, and any validated review into SARIF 2.1.0. Candidate
state and review verdict remain separate properties; only a reviewed `valid`
record maps to a failing result. Rule metadata comes from the versioned rule
registry, and candidate identifiers provide stable fingerprints.

Repository module-size governance uses the tracked
`module-size-decisions.json` registry named by policy. A row is not a size
waiver: it records one reviewed cohesive responsibility, complete direct
dependency boundary, exact physical line count, and a concrete reopen trigger.
The self-contract test requires the registered paths to equal the current
large-owner candidate set and rejects missing, malformed, incomplete, or
line-drifted decisions. Mixed owners must split instead of receiving a row.

## Responsibilities

### Onboarding and public compatibility

`bootstrap.py` owns adopter initialisation. It accepts only explicit paths,
binds every filesystem write to retained no-follow directory descriptors,
requires internal TODO/review paths to be ignored and the policy to remain
trackable, and preserves created incident evidence after a failed attempt. It
does not discover or create parents, adopt a TODO or review ledger observed at
either validation sample, or infer domain applicability. Ledger absence is a
point-in-time observation rather than an atomic reservation. `version.py` owns
the import-safe package identity, while `api_stability.py` inventories every
package-level export and enforces disjoint stable, provisional, and deprecated
lifecycle classes plus exact stable runtime identities.

### Inventory

`git_provenance.py` owns a separate bootstrap trust boundary for Git. It never
uses the ambient `PATH`: a basename is searched only below ordered, explicit
trust roots, while an absolute executable must already be contained by a
declared root. Roots, path components, and the executable must not be
symlinks. Multi-link executables are rejected; POSIX mode checks also reject
group/world-write, set-user-ID, and set-group-ID bits. The runner binds the
resolved path, selected root, semantic version,
SHA-256 executable digest, complete versioned trust policy, and derived policy
digest, then revalidates file
identity and bytes before and after every command. Unsupported versions and
replacement fail closed. POSIX hosts with `/proc/self/fd` or `/dev/fd` execute
the already validated open descriptor, preventing a concurrent pathname swap
from selecting replacement bytes; platforms without a descriptor execution
path fail closed. Every repository-facing invocation overrides
`core.fsmonitor` to `false` and redirects `core.hooksPath` to a reserved absent
path below the protected trust root, so repository-local configuration cannot
execute a monitor or hook during inventory. If that reserved path exists, the
runner fails closed. `git_isolation.py` reads which content filters the repository
and its submodules configure and switches each of them off for the command. It also
closes every connection, so that a missing object starts no program for a fetch.

Every snapshot and execution descriptor is opened by walking absolute path
components relative to already opened directories with no-follow semantics.

`git_inventory.py` uses that runner to resolve the repository root, HEAD, tree,
Git object format, branch, tracked paths, dirty tracked paths, symlinks,
gitlinks, binary content, content digests, and the Git blob identity of the
exact bytes scanned. A dirty worktree file is hashed with Git's canonical
`blob <size>\0<payload>` framing without writing an object, so candidate
evidence cannot attest a stale index blob. Regular content is opened without
following symlinks; one descriptor and one pass derive both SHA-256 and Git
object identity. Exact byte count, descriptor metadata, and pathname identity
must remain stable through the read or inventory construction fails. These
descriptor-anchored no-follow reads and directory opens are owned by
`stable_reads.py`, which the inventory and the other evidence readers share.
Container
ownership mismatch is handled with a process-local `safe.directory` limited to
the explicit audited root after discovery. Global and system Git configuration,
credentials, terminal prompts, replacement objects, optional locks, and
ambient `GIT_*` variables are excluded
from the plumbing environment. Repository-local filesystem monitors, hooks,
signature programs and content filters are disabled per invocation; Git configuration is never changed persistently.
Missing Git state and unsafe path states fail closed.

### Candidate collection

- `language_capabilities.py` is the typed source of truth for suffix ownership,
  relative-dependency parser families, resolution priority, test naming, and
  component-aware repository/filesystem containment. Scanner projections are
  derived from this registry; YAML remains scope-only, while Python and shell
  remain outside non-Python ownership analysis.
- `architecture.py` collects Python import-cycle, layer, facade, ownership, and
  duplication signals.
- `polyglot_architecture.py` collects relative-cycle and dedicated-test-owner
  signals for non-Python tracked languages.
- `godfiles.py` collects responsibility-size candidates and policy-registry
  drift without equating line count with a defect.
- `test_authenticity.py` identifies skips, exclusions, private-helper testing,
  assertion gaps, and production-surface replacement signals.
- `domains.py` reports missing applicability decisions and missing native
  evidence across mandatory audit domains.

Every signal is a candidate. None is permission to edit code.

Configured source roots are repository-prefix contracts over whole path
components. GodFile, authenticity, and polyglot test roots retain their
component-anywhere semantics; Python module-ownership roots retain their
repository-prefix semantics. The shared classifiers reject lexical prefix
collisions such as `src-old` for `src`, canonicalise dot and duplicate-separator
forms, select the most specific overlapping source root, and preserve
scanner-specific naming: plural native `*_tests.<suffix>` owners are recognised
by the polyglot scanner but do not change generic GodFile or authenticity
thresholds.

`candidate_anchor.py` owns the strict candidate-evidence boundary:

- `TrackedBlobAnchor` binds one canonical repository path, an inclusive line
  span, the Git blob identity of the exact scanned bytes, and their SHA-256.
- `RepositoryTreeAnchor` binds one repository-relative locus to the exact HEAD
  tree plus the complete tracked-content SHA-256. It represents missing policy,
  missing registries, missing test ownership, gitlinks, and other
  repository-wide or negative-search state without inventing a blob.
- Candidate identifiers bind the complete anchor. The scanner verifies every
  anchor against the same inventory before building report schema 1.3.
- Human-readable evidence is whitespace-normalised and capped at 512 UTF-8
  bytes. Large cycle and duplicate-owner sets retain their count, full set
  SHA-256, and a deterministic bounded prefix.

Cross-file findings use a deterministic primary blob anchor while the report's
tracked-content digest binds the complete inventory participating in the
finding. Negative searches use repository-tree anchors because their evidence
depends on the absence of a matching tracked owner, not only on source bytes.

Renderers encode non-printable characters at the output boundary. Terminal
paths use UTF-8 percent escapes and Markdown paths use code-span fences sized
to the path. JSON documents escape non-printable characters without changing
decoded values. Canonical digest and signature inputs use their original
serialisation.

The portable inventory is deliberately Git-tracked-only. A rule may reason
about the tracked tree, but it must not infer that an ignored or untracked
artefact does not exist. Any control whose meaning depends on that wider local
reality must consume the explicit policy-declared ignored inventory or remain
`needs-evidence`; tracked-only absence cannot become a failure verdict.
`ignored_inventory.py` validates exact non-tracked Git-ignored paths, walks
parents and final entries with no-follow descriptors, and emits content-free
`observed`, `missing`, or `unavailable` evidence. Missing or unavailable
evidence is not itself a failed control. Concurrent replacement or mutation
fails closed as unavailable evidence and can never produce a mixed digest.

### Evidence records

`rules.py` defines the versioned portable rule registry.
`audit_primitives.py` owns protocol versions, canonical digests, strict field
validators, and shared type contracts. `candidate_anchor.py` defines candidate
and anchor records. `policy_models.py` owns repository policy, domain, and
native-adapter declarations; `models.py` owns report and review records while
preserving the original public policy and primitive imports. Callers must
verify digests during load; silent repair is not permitted. Report schema 1.3
includes `GitExecutableProvenance`, the Git object format, ignored-inventory
evidence, and strict anchored candidates; changing any bound input changes the
report digest. Review-ledger
schema 1.0 is independent and remains unchanged.
`report_diff.py` owns schema 1.0 exact-report comparisons. It partitions exact
candidate identities and only treats a semantic identity with a changed anchor
as relocation. Ambiguous pairings require operator-declared candidate pairs;
repository, branch, policy, rule-pack, and scanner changes require exact
compatibility declarations. Replay binds both parent report digests and does
not assert chronology or correctness.
`digest_dependencies.py` publishes schema 1.8 of the machine-readable graph of
unconditional identity bindings and its own canonical digest. The graph
includes ignored inventory, Git provenance, maturity policy, rule maturity,
and toolchain identities in
addition to the tracked inventory, policy, rule-pack, desired-state, report, report diff,
review, campaign, comparison, task, and closure records. Policy and review
records expose one canonical identity each. Rule-pack version 1.1.0 binds its
schema, registry version, ordered definitions, and definition fields into the
pack digest. Conditional comparison inputs and deliberate stable non-edges are
documented explicitly rather than presented as full bindings.

Canonical identities use finite, interoperable JSON only; NaN and infinities
fail before hashing. The condition, repository-policy, project-intent,
project-profile, evidence-contract, control-definition, and work-task parsers
require their exact versioned field sets. Condition schema 1.1 binds scalar
equality that keeps JSON booleans distinct from numbers and rejects schema 1.0
expressions rather than evaluating identical bytes under changed semantics.
Graph validation emits declaration-order-independent evidence. Rule identifiers
have a finite grammar whose prefix must match the owning audit category, and
all rule-pack versions use canonical semantic-version syntax.

The property-assurance layer is test-only and hash locked. It generates bounded
inputs against public protocol, condition, graph, registry, and path APIs, then
retains every discovered failure as a minimal deterministic regression. This
layer does not redefine production contracts, use private helpers, or convert
randomised coverage into correctness evidence.

### Review, enforcement, and promotion

`review.py` validates reviewer identity, decision state, evidence, timestamps,
report binding, and duplicate prevention. Promotion rescans the repository and
rejects changed HEAD, content, policy, Git provenance, ignored evidence, or
candidate identity.

`rule_maturity.py` derives one `probation` or `active` decision for every
built-in rule from an explicit threshold policy and source-bound completed
reviews. It records repository and reviewer diversity, positive and invalid
decisions, conservative median and nearest-rank p90 effort, and retained
effort-source references. `rule_maturity_manifest.py` owns the explicit
report/review file-reference boundary. Thresholds and identity labels are
operator declarations; the schema does not claim universal calibration or
cryptographic authentication.

`enforcement.py` supports observe, ratchet, and zero modes. A command-line mode
may strengthen but cannot weaken the repository policy. Ratchet and zero
require an exact maturity report whose threshold-policy digest is already bound
by repository policy schema 1.3, and evaluate active rules only. Probationary
candidates remain counted and named in the gate artifact instead of becoming
silent pass state. This repository binding prevents an operator-selected empty
or weaker calibration report from silently weakening ratchet enforcement.

### External source provenance

`source_capture.py` owns bounded retrieval policy, retained-byte capture
identity, and no-follow stable reads. `source_provenance.py` owns exact
advisory, version, standard, and content-digest assertions plus deterministic
offline verification. Claim, policy, capture, and verification are separate
digest nodes. Successful verification is retrieval-policy-only; HTTPS metadata never
becomes publisher-signature evidence or change authority.

`provenance_scan.py` attaches a separately digested record to the static
report. It binds the profile, dependency lock and Scorecard observations to
the repository snapshot. The optional `provenance_attestation.py` verifier
checks locally retained PyPI Publish and SLSA signatures against explicitly
pinned trust material and matches each authenticated subject to its
distribution hash. Signature status and named Scorecard checks stay in the
provenance record.

### Native audit adapters

`adapters.py` owns dispatch and the versioned result envelope;
`adapter_runtime.py` owns fixed-root resolution, Bubblewrap construction, and
bounded process streaming. `adapter_profiles.py` owns immutable Semgrep and
offline Trivy command/parser/domain contracts plus finite structured evidence.
`adapter_workspace.py` builds the exact clean tracked-only input projection and
rejects ignored, untracked, linked, non-regular, oversized, empty, or changing
inputs. External executables are resolved
before execution; the `{python}` token preserves the active virtual-environment
launcher so native controls cannot silently escape the locked toolchain.
Shells are disabled, timeouts are mandatory, outputs are bounded, and results
include executable and input identity. `sandbox_provenance.py` defines the
versioned Bubblewrap compatibility and dpkg-database association record;
`trusted_executable.py` performs no-follow component walks, descriptor-pinned
execution, streaming output bounds, deadlines, and process-group termination.
Built-in tools are mounted from retained descriptors and run only against the
read-only `/workspace` snapshot. Complete `clean` or `findings` evidence may
cover the fixed application-security domain; partial and unavailable evidence
never does. The Trivy profile fixes offline misconfiguration and secret
scanners and makes no vulnerability-database, CVE, SBOM, or supply-chain claim.

### Independent campaigns

`campaign_identity.py`, `campaign_evidence.py`, `campaign_models.py`,
`campaign_inputs.py`, `campaign_store.py`, `campaign_workflow.py`,
`campaign_compare.py`, and `campaign_promotion.py` freeze campaign inputs,
inference identities, Git and sandbox provenance, independent toolchains, and
limitations, and preserve disagreement. Campaign schema 1.9 requires every run
to reproduce the complete
frozen input projection: repository root, HEAD, tree, branch, tracked-content
identity, Git object format, dirty paths, tracked-file count, policy, rule pack,
scanner, required domains, Git provenance, and toolchain. One canonical validator is called by
attestation construction, storage, durable reload, and comparison; a different
trusted binary or omitted adapter is divergence, not an equivalent unrecorded
substitution. The ignored-storage check that persists a campaign, run, or
comparison must also reproduce that frozen identity.
Majority agreement is not converted into truth.

Distinct session or agent labels do not prove independent inference. Each run
attestation binds the provider, exact model, correlation family, and operator.
Runs are joined into one witness transitively when they share either a declared
correlation family or the same provider and exact model. A changed family label
therefore cannot multiply one exact model into independent evidence. Promotion
campaigns require at least two resulting witnesses and at least two declared
operators. Operator labels are retained evidence, not cryptographic identity
proof; deployments must authenticate who may submit them. Promotion reloads
and reconstructs the durable comparison and
requires the selected report and review digests to be members of that exact
eligible comparison.

Witness schema 1.2 retains canonical provider/exact-model pairs rather than
only their independent projections. Strict comparison loading requires both
families and exact-model pairs to be disjoint across witness components.

### Classified coverage residuals

`coverage_residuals.py` validates the tracked
`coverage-residuals.json` contract. A residual is permitted only for an
explicit fail-closed race window, platform primitive, or runtime invariant
that cannot be exercised honestly through the supported public boundary. Each
entry binds the exact owning symbol digest and guard text, names public
regressions around the boundary, records an owner and concrete revisit
triggers, and expires within 90 days.

The same manifest preregisters negative searches that prohibit private
production-helper calls, `object.__new__` construction, and monkeypatched
production internals in the security-sensitive owner tests. Repository audit,
local preflight, and CI validate the manifest. Residuals are visible technical
debt, not coverage credit, waivers, or permission to lower the aggregate CI
threshold.

## Write boundary

The `scan`, review-template validation, and gate paths are read-only unless an
output path is explicitly supplied. Finding promotion requires `--apply` and
writes only the explicitly selected canonical TODO. Campaign writes require a
Git-ignored audit root and use symlink-safe atomic storage.

No command may write credentials, secret variable values, or opaque aggregate
scores into public output.

## Target profile model

The typed desired-state API separates:

```text
StandardPack
  + ProjectProfile
  -> EffectiveProfileLock
  + observed evidence
  -> ControlAssessment
  + declared target
  -> TargetGap
  -> RemediationPlan
```

Conditions are bounded and side-effect-free. Custom procedures are declarative
dependency graphs of argv-only adapter steps. Pack sources, licences,
signatures, and digests are locked. Unsupported evidence remains
`needs-evidence` or `blocked`.

### Signature domains

Ed25519 signs one versioned binary message, never the bare 32-byte payload
digest:

```text
ASCII("RIGOR-FOUNDRY-ED25519") || 0x00 || ASCII("v1") || 0x00
|| uint16_be(len(domain)) || ASCII(domain) || bytes.fromhex(payload_digest)
```

The two accepted domains are `rigor-foundry.standard-pack.v1` and
`rigor-foundry.reviewer-attestation.v1`. The domain length prefix makes the
encoding unambiguous, and both protocol payloads also bind their exact domain.
Using one public key in both protocols therefore does not make either
signature valid in the other protocol.

The standard-pack envelope is schema 1.1 with a pack-signature envelope at
schema 1.0; its external verification evidence is also schema 1.0 and binds the
signature domain. Unchanged nested control, evidence, and remediation records
remain at schema 1.0. Reviewer attestations are schema 2.0. Earlier pack schema
1.0, unversioned reviewer records, envelopes without a domain, and signatures
over a raw digest are rejected. Migration requires regenerating the canonical
payload digest and signing the framed message; there is no legacy verification
fallback.

`model_primitives.py` owns typed variables, constraints, sensitivity labels,
and opaque versioned secret references. `condition_language.py` owns the
bounded, non-executable condition tree. `standard_pack.py` defines versioned
controls and their evidence and remediation contracts. `project_profile.py`
records adopter intent, exact pack selections, overlays, applicability, and
finite authorised waivers.

`profile_resolution.py` combines those inputs into the records in
`effective_profile.py`. Resolution is fail-closed: exact pack pins must match,
secret material is never resolved into the lock, deny and stronger targets
cannot be silently weakened, expired waivers do not apply, and contradictions
remain first-class evidence.

`control_assessment.py` binds outcomes to one effective lock, fresh evidence,
exact adapter-lock digests, and independent reviewer identities and keys
attesting the exact assessment body. Accepted risk requires its own exact,
active `fail` to `accepted-risk` waiver; an applicability, target, or mode
waiver cannot be reused. `remediation_plan.py` and `_remediation_graph.py`
create advisory target gaps and dependency-ordered lanes with exact write sets,
semantic read dependencies, serialisation keys, resource ceilings, rollback
contracts, and argv digests matching exact adapter locks. Parent/child path
overlap is a conflict. Only an independently approved plan can expose
deterministic conflict-safe execution batches. The package does not currently
execute those batches autonomously.

## Work lifecycle

`internal_storage.py` supplies path-confined, Git-ignored, symlink-safe,
crash-durable create and replace operations plus exclusive locks.
`work_models.py` defines digest-bound tasks, append-only state events, evidence,
and ownership. `work_closure.py` binds one immutable task definition to the
exact independently verified closed-event chain; a later archive retains the
original closure identity. Proposal and revalidation events must also reproduce
the task baseline, candidate, and source-report bindings. This protocol is the
durable coordination boundary for future worktree and agent-fleet execution;
it is not itself a process supervisor or permission grant.

## Offline CRA preparation

The offline CRA reporting boundary is an evidence workflow rather than an authority
integration. `cra_protocol.py` owns exact schema, timestamp, and closed-
vocabulary primitives. `cra_registration.py`, `cra_events.py`, and
`cra_submissions.py` own content-addressed product, revision, draft, receipt,
skip, and user-notice records. `cra_timeline.py` computes pure operational
clocks. `cra_payloads.py` keeps statutory-minimum fields separate from optional
operator context and renders deterministic JSON and Markdown with an explicit
non-legal-advice/manufacturer-submission boundary.

`cra_store.py` reuses the ignored-storage trust primitives for append-only
records below `.rigor/cra/`. It verifies the complete linear revision chain,
every record filename and embedded digest, exact payload path and bytes,
single-link/no-follow file identity, and cross-record binding before returning
state. Crash replay may reuse only byte-identical content-addressed payloads;
authoritative records are never replaced. `cra_cli.py` exposes the eight reporting
commands without importing a network client. It records operator declarations
and retained receipt evidence but never submits, sends, assesses legal
sufficiency, or claims authority acceptance.

## Error boundaries

- Invalid or stale external records raise typed validation errors at load or
  command boundaries.
- Git executable discovery, version, replacement, and command failures remain
  explicit runtime errors without falling back to ambient `PATH`.
- Timeouts, missing executables, symlink escapes, digest mismatches, and
  unsupported schemas fail closed.
- Filesystem operations do not use retry loops blindly. Atomic replace and
  directory synchronisation provide crash safety; retry is appropriate only
  for explicitly classified transient operations.

## Packaging

The package uses a `src/` layout, a typed-package marker, Hatchling, an installed
`rigor` entry point, `cryptography` for Ed25519 and PyYAML for bounded
GitHub Actions event parsing. The workflow YAML, expression and scanner owners
remain separate, and alias-expanded execution positions have their own budget.
CI
tests Python 3.11–3.13, builds wheel and source distributions, installs the
wheel outside the source tree, and verifies its metadata and CLI.

## Distributed validation workflows

The CI coordinator owns events, concurrency, same-revision reusable calls and
one aggregate gate. Its quality, tests, coverage, distribution and VS Code
workflows each have one repository owner and one reason to change. Coverage
publishes the test artifact through narrowly scoped OIDC; distribution exercises
the actual wheel, Action and hook; VS Code exercises the real editor. Small
existing documentation, container, security and release workflows retain
cohesive owners rather than introducing empty wrapper layers.

The versioned workflow inventory declares every executable job, including
independent scheduled and release jobs. The tools.ci_workflows reader resolves
actual category sources for existing contracts, refusing duplicate YAML keys,
links and ambiguous call surfaces. The tools.check_ci_workflows guard binds
ownership to the actual graph, narrow permissions and fixed aggregate.
The normal action-pin guard invokes it in audit, preflight and commit hooks.

Repository limits are 200 physical lines and 32 KiB for the coordinator,
1,000 lines and 100 KiB per other workflow, and 16 reusable workflows.
These limits retain provider headroom; they do not justify mixing unrelated
owners. Distinct category concurrency groups cannot cancel their own caller.
