# Security

Treat repository names, paths, file content, configuration, native-tool output,
and archive members as adversarial input.

- Inventory resolves Git only from fixed or operator-declared trust roots,
  rejects symlinked roots/components, enforces a half-open version interval,
  hashes the executable, pins the validated descriptor where the platform
  exposes descriptor execution, and detects replacement before and after every
  command. Platforms without a descriptor execution path fail closed.
  Multi-link executables are rejected; POSIX mode checks also reject
  group/world-writable and elevated-ID executables at validation and hashing.
  Snapshot and execution opens walk every absolute component through no-follow
  directory descriptors, so a post-validation intermediate symlink cannot
  become the trusted baseline.
- Git plumbing receives a minimal environment without ambient configuration,
  credentials, prompts, replacement objects, or optional index locks. The
  runner disables repository-local filesystem monitors and redirects hooks to
  a reserved absent path under the trust root. The declared trust root must
  itself be protected from untrusted writers; an occupied reserved hook path
  fails closed.
- Native processes require explicit consent and use fixed-root executable
  resolution, argv-only invocation, a credential-free environment, a
  no-network read-only bubblewrap sandbox, mandatory timeouts, process-tree
  termination, disabled nested user namespaces, and a streaming aggregate
  output hard cap. Only the descriptors a launch passes on purpose reach the
  sandbox, and standard input is `/dev/null`. Bubblewrap must satisfy a versioned compatibility policy;
  evidence records its semantic version, executable digest, dpkg-reported
  package association/version/architecture/status, package-query executable
  digest, required-option surface, and policy identity, then verifies the same
  identity after execution.
- Gate and campaign artifacts retain native execution digests, bounded counts,
  and structured secret-free sandbox provenance; raw argv, environment values,
  source excerpts, command output, and package-manager output are excluded.
  The dpkg association is package-database evidence, not proof of a repository
  signature or installed-payload checksum; the executable digest identifies
  the inspected and executed binary bytes.
- Built-in profiles copy only exact clean tracked regular files into a bounded
  read-only snapshot, mount the analyser from a retained descriptor, and bind
  executable, configuration, input, version-output, output, and profile
  digests. Ignored/untracked files, symlinks, gitlinks, hard links, concurrent
  replacement, malformed output, timeouts, truncation, and analyser errors
  cannot become clean evidence. The offline Trivy profile claims only
  misconfiguration and secret scanning, never CVE or supply-chain coverage.
  The offline OSV profile requires an exact tracked database manifest, verifies
  every externally supplied official-layout archive without following links,
  and mounts only the verified snapshot into the no-network sandbox. Missing,
  mutated, linked, malformed, unsafe, or oversized database content is
  unavailable evidence, never a clean result. OSV matches do not establish
  reachability, exploitability, remediation priority, or an adjudicated verdict.
- Repository policies must be tracked, non-symlink UTF-8 files inside the
  audited root, and Git index modes and object ids bind every tracked entry.
- Bootstrap writes walk existing parents through retained no-follow directory
  descriptors, create single-link regular files with exclusive creation,
  synchronise file and parent metadata, and revalidate root, parent, path, and
  Git tracked/ignored state before returning. A review ledger present at either
  validation sample is rejected; absence is not an atomic reservation, so a
  concurrent creator can populate the declared path after the final sample. A
  failed two-file attempt preserves any file it created as incident evidence:
  pathname-based rollback is intentionally forbidden because POSIX cannot
  atomically prove an inode identity and unlink that same inode. Concurrently
  replaced data is never deleted by bootstrap.
- Writes require an explicit command and a validated ignored destination.
  Campaign persistence and TODO promotion require the ignored-path check to
  reproduce the executable provenance already bound to the durable evidence.
- Missing evidence never becomes pass.
- External source capture records declared HTTPS acquisition metadata and exact
  retained bytes; it is not publisher-signature or source-authority proof.
  Verification runs offline, is scoped to the explicit retrieval policy, and
  grants no remediation, waiver, suppression, or promotion authority.
- SARIF export validates every supplied review against the exact report and
  retains unreviewed or `needs-evidence` candidates as review results. Only a
  completed `valid` review supplies defect severity. Repository-relative paths
  are URI-encoded while exact anchor paths and object identities remain in the
  RigorFoundry property bag.
- Pack and reviewer clearance requires real Ed25519 verification against an
  explicit integrity-bound public-key trust store. The signed message includes
  a versioned length-prefixed protocol domain, so standard-pack signatures
  cannot replay as reviewer attestations even when a key is shared. Legacy
  raw-digest signatures and domainless envelopes fail closed. Key identifiers
  and raw public keys must both be unique, so aliases for one underlying key
  cannot satisfy independent-review quorum; labels and digest-shaped strings
  do not establish trust.
- CI actions, Python dependencies, the base image, downloaded executables,
  CodeQL bundle, BuildKit image, and local Docker-action images are immutably
  pinned. Project-controlled release downloads verify the retained manifest
  and final executable or archive before use.
- GitHub-hosted `ubuntu-24.04` and official `setup-python` provisioning retain
  a bounded provider-managed manifest residual. Runner labels, action commits,
  and Python patch releases are exact; cache identity is repository- and
  lockfile-scoped. [Issue 9](https://github.com/anulum/RIGOR-FOUNDRY/issues/9)
  tracks the remaining per-artifact identity gap.
- The consumer Action pins its nested action and hash-locks build/runtime
  installation. Inputs cross the shell boundary only through quoted
  environment values. Output targets must be absent, and in-repository targets
  must be untracked and ignored. The system pre-commit hook requires a
  separately hash-locked RigorFoundry installation. Both defaults are
  observe-only and carry no promotion or remediation command.
- `build-release.yml` builds and signs the files of a release for a version tag. It
  takes no input. Its signing job has no checkout and no tool of the build; it holds
  only `id-token: write`, `attestations: write` and `contents: read`. The CI workflow
  guard reads this workflow with the code of the release gate, so a change that the
  gate would refuse is found before a release.
- Package publication uses a protected OIDC environment rather than a stored
  package credential. One job, which can write nothing, rebuilds the wheel and the
  source distribution, and both must match the same-named published GitHub Release
  assets. The comparison fetches them with `python -m tools.compare_release_assets`,
  which repeats a failed transfer but no comparison. The job with the publishing
  identity then downloads the release, checks `SHA256SUMS` and the provenance of both
  files, and uploads them.

## Dependency advisory audits

The Security workflow audits all eleven hash-locked Python profiles (bootstrap,
build, CI, fuzz, native, provenance, runtime, security, Semgrep, test and
test-windows) and the VS Code extension's committed npm lock on every push and pull
request to `main`. Semgrep has its own lock and environment; see
[Semgrep in its own environment](#semgrep-in-its-own-environment). Python audits
require hashes, avoid installation and fail when dependency collection fails.
The npm audit includes development dependencies and uses the default failure
threshold. Advisory findings and registry errors block the jobs, except a finding
that an unexpired waiver in `.github/dependency-waivers.json` covers (see below).

The extension's lock overrides glob to 15.0.5 and minimatch to 11.0.14 for every
development tool that requires them, fixing GHSA-3g3m-2fjr-6pw4,
GHSA-qxr8-q827-836c, GHSA-hp5p-9wvv-f553, GHSA-c2rc-mfgr-7g6v and
GHSA-ph72-6qx5-m2gq in glob and GHSA-g3hv-75wg-m249, GHSA-cf2h-pxjq-68xw,
GHSA-c859-jr93-m5j4, GHSA-2mvf-44v5-7m6v, GHSA-49wm-jrhm-7jr8 and
GHSA-x3pc-7mcg-p4r2 in minimatch on those paths. cross-spawn is locked at 7.1.2 inside
ESLint's declared range (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh) and needs no
override. typedoc 0.28.20 is the one exception: it
calls minimatch's `matchOne`, which minimatch 11 made private
([TypeStrong/typedoc#3150](https://github.com/TypeStrong/typedoc/issues/3150)),
so it keeps minimatch 10.2.6. The npm audit reports that path until a compatible
release exists. `tests/test_editor_dependency_overrides.py` pins the override set
and fails if any other package resolves an unpatched copy. The npm audit does not
report the advisories that six further packages repair in the lock;
`tests/test_repaired_releases.py` names them and holds the releases. None of these
development tools is packaged into the extension.

### Expiring npm development waivers

On 2026-12-04 the owner granted a time-boxed waiver for the two advisories on
typedoc's minimatch 10.2.6 copy, GHSA-g3hv-75wg-m249 and GHSA-c859-jr93-m5j4.
The register `.github/dependency-waivers.json` names the current grant and the day
on which it expires. Both CI audit steps run
`editors/vscode/scripts/npm-audit-gate.mjs`, which runs the plain `npm audit --json`
in the extension directory and fails on every finding unless an active waiver
names its advisory, its exact lock path and its locked version. The lock must
show that copy as development-only and resolved by exactly one direct development
tool, the waiver's `required_by`. A waiver that matches no finding also fails the
gate, so a fixed path cannot keep a stale waiver.

A waiver covers only the extension's npm lock and lasts one to seven days from its
grant. From its `expires` day the dependency-waiver guard and the gate both fail,
so renewing it needs a new grant in the register. Python locks accept no waivers.

The repository's dependency-waiver guard also checks the actual Git-visible
lock inventory, exact scanner commands, event enrolment and the aggregate
`security-gate`. Both scanner jobs must succeed, including when one is skipped
or cancelled. Adding another lock requires explicit audit enrolment; an
unsupported lock fails the guard. The guard accepts only the expiring npm
development waivers described above and rejects any `--ignore-vuln` workflow
option.
These source checks do not prove that hosted branch protection requires the
gate or that the current head has passed a hosted audit.

## GitHub-hosted AppArmor boundary

Ubuntu 24.04 mediates unprivileged user namespaces and requires applications
that need them to be explicitly allowed by an AppArmor profile. The CI runner
therefore retains a path-specific `/usr/bin/bwrap` profile with
`flags=(unconfined)` and one `userns,` rule. This profile is deliberately not
claimed as the native-audit sandbox: it is only the compatibility attachment
that lets the root-owned Bubblewrap executable create the initial namespace.
The audited Bubblewrap argument contract supplies the read-only, no-network,
credential-free boundary and disables nested user namespaces. See Ubuntu's
[unprivileged user namespace restriction](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/#apparmor-unprivileged-user-namespace-restrictions)
and Bubblewrap's
[sandbox security contract](https://github.com/containers/bubblewrap#sandbox-security).

CI remains pinned to the Ubuntu 24.04 runner family, asserts that the global
restriction is still enabled, loads only the path-specific profile, records
the installed package/version, and executes the same compatibility flags in a
smoke sandbox. Regression tests reject a global sysctl disable, additional
AppArmor permissions, profile removal, or omission of nested-userns disabling.
A compromised runner administrator, kernel, root-owned package database, or
root-owned launcher is outside this boundary; RigorFoundry detects identity or
package drift during an audit but does not claim to withstand a compromised
host root.

Report suspected vulnerabilities through a private channel listed in the
[security policy](https://github.com/anulum/rigor-foundry/security/policy).

## Security-tool lock maintenance

The security lock pins Bandit, pip-audit and PyYAML. Semgrep has its own
isolated lock, `requirements/semgrep.txt`, which pins Semgrep `1.189.0`.
The security lock is made with `pip-compile` on Python 3.11: use an environment
with the `pip-tools` version pinned in `requirements/ci.txt` and retain the
complete CI constraints. The Semgrep lock is made with the `uv` pinned there,
because `pip-tools` cannot replace a version that Semgrep itself demands. It
shares no environment with the CI lock and takes no constraint from it. Both keep
SHA-256 hashes and the command in their header. Regenerate from the repository
root, as `make lock` does:

```sh
python3.11 -m piptools compile --allow-unsafe --generate-hashes --strip-extras \
  --upgrade --constraint requirements/ci.txt \
  --output-file requirements/security.txt requirements/security.in
python3.11 -m uv pip compile requirements/semgrep.in \
  --override requirements/semgrep-overrides.in --generate-hashes \
  --python-version 3.11.5 --exclude-newer "7 days" --upgrade \
  --output-file requirements/semgrep.txt
```

Keep the canonical seven-line licence header above the generated header.
After regeneration, run the strict audit and install the entire hash-locked
security profile in a fresh environment, then run pip check and Bandit.

### Semgrep in its own environment

Semgrep `1.189.0` and the packages only it needs stay out of every other
profile, as the owner decided on 2026-11-23, because every Semgrep release
demands versions with published advisories. This one asks for `mcp==1.29.0` and
`wcmatch~=8.3`. `requirements/semgrep-overrides.in` names the repaired releases,
the lock is made with them, and the dependency audit reads this lock like every
other one. Semgrep's own metadata refuses the two versions, so the lock is
installed with `--no-deps`. The scanner tests show that Semgrep works with them.

**The repository policy scan** runs the official image
`docker.io/semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`
without network access, with a read-only root and a read-only workspace, an
explicit finite stack limit, and metrics and the version check off:

```sh
docker run --rm --network none --read-only --tmpfs /tmp:rw,size=256m \
  --ulimit stack=8388608:8388608 --user "$(id -u):$(id -g)" --env HOME=/tmp \
  --env SEMGREP_SEND_METRICS=off --env SEMGREP_ENABLE_VERSION_CHECK=0 \
  --volume "$PWD:/src:ro" --workdir /src \
  docker.io/semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 \
  semgrep scan --error --metrics off --config .semgrep.yml src tools
```

- **The scanner tests** use the hash-locked `requirements/semgrep.txt`,
  installed into its own environment at `$pythonLocation/rigor-semgrep-venv`.
  The `semgrep` and `pysemgrep` entry points are copied into
  `$pythonLocation/bin` as regular files with mode `0755`, so the trusted
  executable checks and the adapter sandbox are the same as for any other
  installed tool. The audited interpreter cannot import Semgrep, and
  `python -m tools.check_semgrep_isolation` refuses a virtual environment, an
  importable `semgrep` module and any distribution that only the isolated
  lock pins.
- **One version in both places.** The dependency audit guard requires the image
  tag to equal the isolated lock's Semgrep pin, the image to carry a digest,
  and no other lock to pin Semgrep. Move the image digest and the isolated
  lock in the same change.
- **Advisories that no audit reports.** Some maintainers publish an advisory
  only in the repository of their package, and `pip-audit` does not know it.
  Four packages of this lock had such advisories on 2026-12-24.
  `tests/test_repaired_releases.py` keeps the locks at the repaired releases.
  `anyio` 4.16.0, in the lock and in the image, has GHSA-g36m-r6gw-cj73 and no
  repaired release: `run_process` and `open_process` run a single path through
  the shell. Of the locked packages only `mcp` calls one of them, with a list,
  and no check here starts its client. Review this by 2027-01-22.
- **The advisories only the image still carries.** The official image brings
  Semgrep's own versions of the packages below, and `pip-audit` does not read
  it. The scan starts no MCP server and has no network. `wcmatch`, which expands
  braces with `bracex`, compares the paths of the scanned commit, which on a
  pull request can come from outside: hostile paths can make the scan slow, and
  the job's time limit then ends it. The image also holds pip 25.1.1 and
  setuptools 80.9.0, which have eight known advisories. The lock does not need
  them, and the scan installs and builds nothing, so the table leaves them out.
  Each advisory is named here with its package, the version in the image and a
  review-by date. Review every row by its date, or at the next Semgrep release if
  that comes first, and remove it when the image no longer carries that version.
  A test refuses a row whose version the audited lock pins, a row of another
  Semgrep version and a row whose review-by date has passed.

    | Advisory | Package | Version in the image | Semgrep | Review by |
    |---|---|---|---|---|
    | GHSA-pp9p-82pw-f8cj | bracex | 3.2.4 | 1.189.0 | 2027-01-22 |
    | GHSA-qx49-fqc8-xw99 | mcp | 1.29.0 | 1.189.0 | 2027-01-22 |
    | GHSA-rwrf-2pqf-9j8j | mcp | 1.29.0 | 1.189.0 | 2027-01-22 |
    | GHSA-w4fh-qvv9-3v23 | mcp | 1.29.0 | 1.189.0 | 2027-01-22 |
    | GHSA-5h93-6whr-6q8j | mcp | 1.29.0 | 1.189.0 | 2027-01-22 |
    | GHSA-84m7-p3x7-pcfv | mcp | 1.29.0 | 1.189.0 | 2027-01-22 |
    | GHSA-fmmv-w9g8-j3gc | mcp | 1.29.0 | 1.189.0 | 2027-01-22 |
    | GHSA-qj86-fwff-p8c8 | python-multipart | 0.0.34 | 1.189.0 | 2027-01-22 |
    | GHSA-v2qr-c7qm-5hwr | python-multipart | 0.0.34 | 1.189.0 | 2027-01-22 |
    | GHSA-2mhv-3mch-9wvq | python-multipart | 0.0.34 | 1.189.0 | 2027-01-22 |
    | GHSA-g2cf-gvmv-xqv6 | starlette | 1.10.0 | 1.189.0 | 2027-01-22 |
    | GHSA-r9ph-x68w-rx5r | starlette | 1.10.0 | 1.189.0 | 2027-01-22 |
    | GHSA-c375-xmjr-3hg8 | starlette | 1.10.0 | 1.189.0 | 2027-01-22 |
    | GHSA-x93w-7jmp-whwp | starlette | 1.10.0 | 1.189.0 | 2027-01-22 |
    | GHSA-rhw4-jf8v-p749 | urllib3 | 2.8.0 | 1.189.0 | 2027-01-22 |
    | GHSA-8qhf-47q9-4g2j | urllib3 | 2.8.0 | 1.189.0 | 2027-01-22 |
    | GHSA-3964-798m-7ccq | urllib3 | 2.8.0 | 1.189.0 | 2027-01-22 |
    | GHSA-c576-wqhc-7pm8 | urllib3 | 2.8.0 | 1.189.0 | 2027-01-22 |
    | GHSA-53pm-wgxf-c6qf | wcmatch | 8.5.2 | 1.189.0 | 2027-01-22 |
    | GHSA-5fhc-4v76-7q52 | wcmatch | 8.5.2 | 1.189.0 | 2027-01-22 |
    | GHSA-84v8-qmgq-9g88 | wcmatch | 8.5.2 | 1.189.0 | 2027-01-22 |
    | GHSA-pr9p-wrrx-w388 | wcmatch | 8.5.2 | 1.189.0 | 2027-01-22 |
    | GHSA-q36h-9cxh-6vvp | wcmatch | 8.5.2 | 1.189.0 | 2027-01-22 |

The security job uses Python `3.15.3` and installs the hash-locked security and
test profiles and the isolated Semgrep environment. Before dependency audits,
it exercises the actual clean scan, both repository-rule refusals and a missing
scanner through `tests/test_semgrep_runtime.py`, requiring 100% coverage of that
complete test owner. The dependency-waiver guard requires this unconditional
step, the isolation guard and the image policy scan.
The dependency audit checks the optional provenance verifier lock with
the same hash verification and blocking result as the runtime lock.

The launcher requires a finite host soft
stack limit and lowers its own hard stack to that same value before replacing
itself with the installed scanner. This bounds Semgrep's native child-process
stack on Python 3.15 without changing the caller's limits or system settings.
An unlimited soft stack or missing scanner fails before scanning; findings and
scanner errors retain their original nonzero exit status. The arguments and
repository rules are unchanged. The local lock qualification does not establish
hosted CI or runtime admission.
