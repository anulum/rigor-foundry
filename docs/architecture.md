# Architecture

The [repository boundary decision](adr/0001-repository-boundary.md) defines
where evidence collection, adjudication and authority to change a repository
are owned.

The [selected dispatch applicability API](selected-dispatch-applicability.md)
extracts the actual invocation and evaluates active signed clauses under one
retained chain and semantics context. Its journal-backed rate reader checks
actual descriptor history. The API returns after closing verification and
leaves effect permission, accounting and handler execution to the qualified host.

The [dispatch permit candidate API](dispatch-permit-candidates.md) binds exact
v2.1 decision digests to an external issuer signature under six distinct signing
roles. Verification checks the bounded window and issuer lifecycle with
caller-selected UTC time; host selection and admission remain separate.

The separate [permit consumption ledger](permit-consumption-ledger.md) supplies
durable UUID replay refusal and complete binary-history checks. Actual file
custody and append-lease lifetime are checked through public storage operations;
protected selection, signature validity and handler admission remain separate.

The [permit anchor verification API](permit-anchor-verification.md) binds ordinary selections
to complete ledger and journal histories under retained ordered locks. Immutable
recovery evidence is checked separately for canonical bytes, file custody and
its exact selected-chain commitments. Pending intents and final damage refuse
ordinary reads; authenticated destructive recovery remains a supervisor duty.

RigorFoundry treats a repository audit as an evidence pipeline, not a verdict
generator.

1. A fixed-root Git trust policy selects one non-symlink executable and binds
   its path, root, version, executable digest, and policy digest.
2. Git inventory freezes the exact tracked paths, objects, tree, object format,
   and dirty state; an optional declared ignored inventory separately records
   bounded content-free local evidence through no-follow POSIX descriptors or
   retained native Windows NTFS handles.
3. Portable scanners emit candidates anchored to the exact scanned blob or
   repository tree; declared native adapters emit bounded execution evidence.
4. Review records bind decisions to exact report and policy digests.
5. Report-diff records bind two exact reports and replay candidate identity and
   anchor transitions without asserting chronology or correctness.
6. A separate maturity report evaluates each rule against explicit adjudication,
   false-positive, reviewer-diversity, and reviewer-effort thresholds.
7. SARIF projects candidates and optional review verdicts without merging them.
8. Desired-state profiles resolve adopter rules and typed project variables.
9. Gap records become dependency-ordered remediation plans only after evidence
   and approval gates pass.

Rule maturity is an enforcement-admission boundary, not a scanner verdict.
Every built-in rule has exactly one derived `probation` or `active` assessment.
Ratchet and zero modes require the maturity artifact and evaluate only active
rules; probationary candidates remain explicitly counted and named. Repository
policy schema 1.3 must bind the exact threshold-policy digest before either
mode can run, so a CLI caller cannot substitute an empty or weaker calibration.
Thresholds are supplied by the adopter. RigorFoundry does not claim that one
false-positive or effort limit fits every repository. Case records bind exact
report, candidate, review, repository, reviewer, and retained effort-source
references. Repository and reviewer labels are declarations, not cryptographic
identities.

The SARIF projection is read-only. It takes the versioned rule registry and an
integrity-verified report, validates optional reviews, and emits stable rule
indices, candidate fingerprints, repository-relative locations, and the exact
blob/tree anchor in a property bag. See [SARIF export](sarif.md).

The repository policy names a tracked module-size decision registry. Each row
documents one cohesive owner, its direct dependency boundary, exact physical
line count, and a concrete reassessment trigger. Registry rows do not suppress
large-owner candidates. The self-contract requires exact coverage of the
current candidate set; a mixed-responsibility owner must split.

Adopter initialisation is a separate, explicit write boundary. `bootstrap.py`
requires the caller to name the policy, canonical TODO, review ledger, and
source/test roots; it creates only the absent policy and TODO through retained
no-follow directory descriptors. It never infers applicability and rejects a
ledger present at either validation sample. Ledger absence is not atomically
reserved against a concurrent creator. `version.py` owns package/CLI identity,
and `api_stability.py` classifies every package-level export under a versioned
stable, provisional, or deprecated contract.

Portable scanner scope is projected from one typed language-capability
registry. The registry separately records unreadable-content scope,
responsibility metrics, polyglot ownership, dependency-parser families, and
deterministic extensionless/index resolution order. This keeps deliberate
differences explicit: YAML is scope-only; Python, stubs, and shell participate
in responsibility review but not polyglot ownership; native languages without
a relative-import parser still participate in dedicated-test ownership.

Repository-relative source roots use whole-component prefix containment and
choose the most specific overlapping owner. GodFile, authenticity, and
polyglot test roots use whole contiguous components at any repository depth;
Python module ownership preserves repository-prefix test roots and its narrower
`test_`/`_test.py` naming. Common generic test names are shared by the other
collectors, while singular and plural native suffixes are a deliberate
polyglot-only extension.
Resolved filesystem containment is available for non-security-sensitive path
classification; descriptor-bound no-follow inventory remains authoritative at
filesystem trust boundaries.

Pack resolution and reviewer clearance cross an explicit cryptographic trust
boundary. Detached Ed25519 signatures cover a versioned framed message with a
length-prefixed protocol domain and canonical digest bytes. Standard packs use
`rigor-foundry.standard-pack.v1`; reviewer attestations use
`rigor-foundry.reviewer-attestation.v1`. Public keys live in integrity-bound
trust stores, and every clearance path reverifies the signature rather than
trusting serialised booleans or proof labels. Raw-digest signatures and
domainless legacy envelopes are not accepted.

The records stay separate so that missing evidence, accepted risk, failed
controls, and completed remediation cannot be collapsed into a misleading
boolean. The normative design and module map are maintained in
[ARCHITECTURE.md](https://github.com/anulum/rigor-foundry/blob/main/ARCHITECTURE.md).
The [digest-dependency graph](digest-dependencies.md) defines every
unconditional identity edge, its stable non-edges, and the production mutation
proofs required for a schema change.

Report differences are a separate evidence boundary. Exact candidate identity
establishes retention; an anchor-independent semantic digest supports only
unambiguous relocation matching. Operator-declared pairs resolve ambiguity and
become content-addressed evidence. Repository, branch, policy, rule-pack, and
scanner changes require exact compatibility declarations. The comparison does
not prove ancestry, chronology, remediation, regression, or correctness.

The tracked classified-residual contract records fail-closed race windows,
platform primitives, and runtime invariants that cannot be exercised honestly
through supported public surfaces. Every entry binds an exact symbol digest,
guard, owner, public regressions, revisit triggers, and a maximum 90-day review
window. Preregistered negative searches prevent those residuals from becoming
an excuse to restore private-helper tests or monkeypatched production
internals. Repository audit and CI enforce the contract.

## Offline CRA preparation boundary

Offline CRA preparation is a separate append-only evidence boundary.
Registration, event revisions, drafts, receipts, skips, and user notices are
content-addressed below ignored `.rigor/cra/` state. Replay verifies the whole
linear event chain plus record and payload bytes before the pure timeline
engine computes clocks. The CLI contains no authority or user transport; see
[Offline CRA Article 14 preparation](cra-reporting.md).

## Candidate evidence boundary

Tracked-blob anchors contain the repository-relative path, inclusive line span,
exact Git blob identity of the bytes inspected, and their SHA-256. For dirty
tracked files, Git's canonical blob framing is computed over the worktree bytes
without writing an object; the stage-zero index identity is not substituted.
This applies to text, binary, non-UTF-8, symlink, and oversized tracked content.
Regular files use one no-follow descriptor and one pass for SHA-256 and Git
blob hashing. A changed byte count, descriptor snapshot, or pathname identity
aborts inventory construction rather than emitting a mixed anchor.

Repository-tree anchors contain a repository-relative locus, fixed state span
`1:1`, exact HEAD tree identity, and the complete tracked-content SHA-256. They
are used for missing policy, missing registries, missing test owners, gitlinks,
and other absence or repository-wide findings. They never claim that an absent
path has a blob.

Candidate identifiers bind the complete anchor. Report schema 1.3 also records
the Git object format and digest-bound ignored evidence, so SHA-1 and SHA-256 repositories cannot be
reinterpreted. Report schema 1.4 adds `related_anchors`, a second exact blob span
for a candidate, such as the `go.mod` line that requires what a `go.sum`
candidate stands for, bound by the report digest. Every anchor, related ones
included, is checked against the same inventory before report construction. Human-readable excerpts remain separate, whitespace-normalised,
and limited to 512 UTF-8 bytes; large member sets carry a full count and
SHA-256 with a bounded deterministic prefix.

## Start of a command

Each command of `rigor` stands in a module whose name ends in `_cli`. The table in
`cli_commands.py` gives every command its line of help and the function that adds it.
`cli.py` reads the first argument, loads the module of that command and leaves the others
unread. The version, the general help and a wrong command are answered from the table alone.
A new command needs its module and its row in the table; the tests compare the two.

## One pass over the files

Several rule families judge files one by one: tests, application security, reliability, data
and privacy, numerical tests, operations, clocks in tests, size, module structure and the
public names. `file_rules.py` names them, and `rule_families.py` hands them each tracked file
in turn. A `SourceFile` is shared by all of them. It splits the text and runs the Python
parser at most once, and only when a family asks; `SyntaxNodes` sorts the nodes of the parsed
file by their kind in one walk. The tree is dropped before the next file is read, so the
memory that a scan needs does not grow with the number of files.

A family that compares files with each other, such as the one for module structure, keeps a
few facts of each file and decides after the last one. The code cells of a notebook go through
the same rules as far as they need no other file. The parser runs under the warning filters
of the caller, and its warnings about a file appear once in a scan.

The parser is that of the Python that runs the scan. A file for a later version, or one that is
nested too deeply, is a candidate of its own (`GV002-unscanned-tracked-code`, for a test
`TA009-unparseable-python-test`), because no rule can find anything in it; the scan goes on with
the other files. Run RigorFoundry with the newest Python that the repository is written for.

## Repeated Python architecture scans

The Python architecture scanner can reuse bounded source facts across
scans in the same interpreter. Every scan runs the Python parser under the
caller's current warning settings before reusing facts from a successful parse.
Each observation is bound to the exact current
tracked file, path, mode, content and blob identities, module name and resolved
policy. The interpreter and installed rule implementation share the lifetime
of the observations. The scanner derives facts from large inputs afresh and
stores no observations on disk.

Import resolution uses the complete current module set. Test ownership and
duplicate-body findings are recomputed from the live repository cohort. Adding
a test owner or another module can therefore change the report for a source
file with identical bytes. Inventory, ignored evidence and report anchors are
collected on every scan. Git supplies the live revision, tree and object format
in one invocation, followed by the existing branch, index and worktree reads.

## External source boundary

`source_capture.py` owns bounded retrieval policy, retained-byte capture
identity, and no-follow stable reads. `source_provenance.py` owns exact
advisory, version, standard, and content-digest assertions plus deterministic
offline verification. Claim, policy, capture, and verification are separate
digest nodes. Successful verification is retrieval-policy-only; HTTPS metadata never
becomes publisher-signature evidence or change authority.

## Isolation boundary

Git plumbing never resolves from ambient `PATH`. The default platform policy
uses fixed installation roots; operators can replace it with explicit absolute
roots and a bounded supported-version interval. Symlinked paths, version drift,
and executable replacement fail closed. Repository-local filesystem monitors,
hooks, signature programs and content filters are disabled for plumbing calls, and report/campaign digests retain
the observed executable identity plus its complete versioned trust policy.
No-follow descriptor-relative component walks bind validation to hashing and
execution; a platform without descriptor execution fails closed.

Native tools execute with resolved binaries, argv-only invocation, bounded
output, and timeouts. Bubblewrap itself crosses a separate host-trust boundary:
a versioned policy constrains its fixed path, owner/mode/link state, semantic
version, dpkg-reported package association/version/architecture/status,
package-query executable, and required option surface. The dpkg fields are not
a repository-signature or payload-checksum proof; the executable SHA-256 is the
observed binary identity. Enforcement and campaign artifacts retain the
complete provenance, and pre/post execution inspection rejects drift. The
sandbox disables nested
user namespaces in addition to unsharing the initial network and mount state.

On GitHub's Ubuntu 24.04 runners, the path-specific AppArmor profile only
permits `/usr/bin/bwrap` to create the initial user namespace while the global
restriction remains enabled. `flags=(unconfined)` is an explicit compatibility
attachment, not a claimed confinement layer; the attested Bubblewrap arguments
define the native-audit sandbox.

Remediation work is designed for exact path claims and independent worktrees
so non-conflicting procedures can proceed concurrently without sharing a
mutable staging area.

## Campaign promotion boundary

Campaign schema 1.9 binds every run to an explicit provider, exact model,
model-correlation family, and operator. Comparison groups all runs with one
correlation family or one provider/exact-model pair into transitive connected
components. Each component is one witness and binds the exact participating
attestation, report, review, and witness digests. A promotion campaign is
eligible only when it is otherwise resolved and contains at least two witnesses
and two declared operator identities. Operator labels are declarations; access
control or a future signature layer must authenticate the submitting operator.
Witness schema 1.2 preserves canonical provider/exact-model pairs, and strict
comparison parsing rejects any family or exact pair shared by two components.

Promotion reloads the ignored durable campaign, runs, reviews, and comparison;
opens every path through no-follow directory descriptors, requires single-link
bounded record files, revalidates schema and campaign relations, reconstructs
the comparison, and admits only a report and review that participated in that
exact comparison. Diagnostic campaigns, same-family repetition, and exact-model
aliasing cannot authorise promotion.

## Offline witness policy boundary

`rigor_foundry.witness_policy` holds RIGOR's side of the offline witness
policy rules. It is disabled: nothing in RIGOR calls it, and no verdict adopts,
persists or authorises a policy.

A profile makes four choices, each with an increasing order:

- placement: `local` before `separate`;
- host proof: `local_only` before `owner_enrolled` before `attested`;
- custody of the service key: `software` before `hardware`;
- custody of the witness key: `software` before `hardware`.

A policy digest is the SHA-256 of a profile's RFC 8785 bytes. RIGOR keeps
the digests it will assess in `witness_policies.v1.json`, a canonical, sorted
list that is empty today and pinned by digest in the module. Only the owner
adds an entry, in its own reviewed change.

Payloads are either the rehearsal format (`uwg.witness.draft1`) or the anchor
format (`uwg.anchor.v1`). A journal name is 1 to 128 bytes of printable ASCII
without spaces, compared exactly. Epochs and positions are exact integers from
1 to 2^53 − 1, an interval is never empty, and the leaf is
`uwg.event.v1.jcs-sha256`. Every result names the payload schema it assessed,
or none when the payloads did not parse to one schema. A verdict on rehearsal
payloads is never one on anchors.

The caller gives the following, each from an independent source:

- the canonical prior and offered payloads;
- the active policy digest from the last accepted boundary;
- both profiles;
- the reviewed list and its pin.

The verdict is `UNASSESSED` when any input is missing, non-canonical, stale,
mismatched or unlisted. A genesis prior is also `UNASSESSED`.

Otherwise the verdict is the first of these that applies:

- `WRONG_PRIOR` when the offered payload does not cite the prior's digest, or
  changes journal or epoch;
- `UNCHANGED` when the policy is the same;
- `NO_TRANSITION` unless the transition approval is exactly the canonical scope
  (journal, epoch, prior digest, old and new policy and list pin);
- `UPGRADE` when no axis loses;
- `DOWNGRADE_BLOCKED` unless the owner approval of reduced assurance is that
  scope plus the exact sorted losses;
- otherwise `REDUCED_ASSURANCE`.

Approvals are compared with their scope only. Their signatures are not
verified, and every result reports `structural-unverified`.

The first anchor after a genesis has its own verdict, in
`rigor_foundry.witness_policy_genesis`, and a genesis is never a transition
prior. The production genesis is a closed, policy-free object (`uwg.genesis.v1`:
journal, epoch, leaf). An owner-held configuration (`uwg.genesis-config.v1`)
binds its digest to the initial policy and to the reviewed list's digest.

The verdict is `UNASSESSED` for any of the following:

- a missing, malformed or non-canonical genesis or configuration;
- a draft genesis;
- a configuration that disagrees with the genesis or with the independent list
  pin;
- an unlisted or mismatched initial profile;
- a rehearsal payload;
- any supplied approval.

Otherwise:

- `WRONG_PRIOR` when the anchor does not cite the genesis digest, changes journal
  or epoch, or does not start at position 1;
- `NO_TRANSITION` (`genesis-policy-change`) for any other policy, which no
  approval cures;
- otherwise, structurally, `UNCHANGED`.

`rigor_foundry.witness_policy_evidence` assesses whether the evidence behind
one anchor shows two independent computations. A trusted verifier supplies
it, and every result says `verifier-supplied`: this module cannot tell
verified identities from fabricated ones and grants nothing by itself.

For each computation, the evidence names:

- a principal: a user identifier on an enrolled host;
- a process instance: boot identifier, process identifier and start time;
- implementation and build pins.

For each role (`uwg_service`, `uwg_witness`), it names the verified stem and
raw Ed25519 and ML-DSA-65 public components, the certificates, the scopes and
the envelope digest.

The profile must be the anchor's policy. The verdict is the first of these
that applies:

- `UNASSESSED` when any of that is missing or malformed, when the two roles'
  scope sets differ, or when a local placement spans two hosts. Equal scope
  sets are a cross-check only; the required set is the verifier's.
- `VERIFIER_NOT_INDEPENDENT` when one principal, process instance, key
  component or envelope served both roles.
- `HOST_PROOF_MISSING` when a separate placement has local-only host proof or
  one host, or a claimed enrolment or attestation does not name exactly the
  hosts the two computations used.
- `HARDWARE_UNPROVEN` when a key in claimed hardware custody lacks a record
  bound to its exact bytes, or a record names a key in software custody.
- Otherwise `EVIDENCE_CONSISTENT`.

One host with separate accounts and software keys reaches
`EVIDENCE_CONSISTENT`. Different accounts never imply different hosts.
