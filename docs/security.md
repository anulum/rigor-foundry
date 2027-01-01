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
  runner disables repository-local filesystem monitors and redirects hooks and
  signature programs to a reserved absent path under the trust root. It also
  switches off every content filter that the repository or a submodule configures and
  opens no connection for a missing object
  ([Git command provenance](git-provenance.md)). The declared trust root must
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
  gate would refuse is found before a release. No job that can run for a release or for a
  version tag restores a cache, so another run of the repository cannot put a file into it.
  This holds for the packages, the image and the documentation, and the same guard reads it
  in every workflow. It is what the
  [isolated builds of SLSA](https://slsa.dev/spec/v1.2/build-requirements#isolated) ask for.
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
test-windows) and the VS Code extension's committed npm lock on every push to a
branch and every pull request to `main`. A version tag names a commit that has these
checks already, or the release refuses it. Semgrep has its own lock and environment; see
[Semgrep in its own environment](#semgrep-in-its-own-environment). Python audits
require hashes, avoid installation and fail when dependency collection fails.
The npm audit includes development dependencies and uses the default failure
threshold. Advisory findings and registry errors block the jobs, except a finding
that an unexpired waiver in `.github/dependency-waivers.json` covers (see below).

The extension's lock overrides glob to 15.0.20 and minimatch to 11.0.33 for every
development tool that requires them, fixing GHSA-3g3m-2fjr-6pw4,
GHSA-qxr8-q827-836c, GHSA-hp5p-9wvv-f553, GHSA-c2rc-mfgr-7g6v,
GHSA-ph72-6qx5-m2gq, GHSA-w4g8-mp59-hhc3 and GHSA-c239-qjhw-c3qg in glob and
GHSA-g3hv-75wg-m249, GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4,
GHSA-2mvf-44v5-7m6v, GHSA-49wm-jrhm-7jr8, GHSA-x3pc-7mcg-p4r2,
GHSA-j45f-28x4-x885 and GHSA-58cg-cf7x-xrp8 in minimatch on those paths.
cross-spawn is locked at 7.1.2 inside ESLint's declared range
(GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh) and needs no override. The typedoc
0.28.20 command searches for its source files with minimatch's `matchOne`, which
minimatch 11 made private
([TypeStrong/typedoc#3150](https://github.com/TypeStrong/typedoc/issues/3150)).
`editors/vscode/scripts/build-api-docs.mjs` therefore hands typedoc the files of the
TypeScript project through its public interface, and the search does not run.
`tests/test_editor_dependency_overrides.py` pins the override set
and fails if a package resolves an unpatched copy. The npm audit does not
report ten of the fifteen advisories in glob and minimatch, nor those that six
further packages repair; `tests/test_repaired_releases.py` holds the releases. None of these
development tools is packaged into the extension.

After these audits `python -m tools.check_osv_locks` compares all locks with the
[OSV database](https://osv.dev), which also holds the reports of the OpenSSF about malicious
packages. The audits above do not ask for those. The scan job installs the pinned OSV-Scanner
and fails on every entry that no active waiver names, on a lock from which the scanner read
nothing, and when there is no answer. A file `osv-scanner.toml` beside a lock could hide
entries, so the scanner gets an empty one in its place. With `--database FOLDER` the command
reads a local copy of the database and asks nothing over the network.

### Advisories in the repositories of the packages

Some maintainers publish an advisory only in the repository of their package. The databases
that the checks above read do not have it, so those checks stay silent. The workflow
`upstream-advisories.yml` runs `python -m tools.check_upstream_advisories` every week. It asks
the registry of each locked package for the repository, and GitHub for the advisories there.

- **What fails.** An advisory that names a locked version fails the run. So does one whose
  affected versions the program cannot read, one under a name that leaves the package open, and
  a repository that GitHub does not show.
- **The register.** `tools/upstream_advisories.toml` holds the advisories that somebody has
  read and that do not matter here, each with its reason. An entry that no finding needs any
  more fails too.
- **The proof that the answers count.** Every run also asks for a release that is known to be
  affected. When its advisory is missing, the run fails.
- **What stays open.** The report names the packages without a repository on GitHub. For them
  the databases are all that is asked.

The check needs the network and the state of other sites, so it is no gate for a change. To run
it by hand, set `GITHUB_TOKEN`: without a token GitHub answers only 60 questions an hour, and
the locks need several hundred.

### Expiring npm development waivers

The register `.github/dependency-waivers.json` holds no waiver at present. An entry names
the owner's grant and the day on which it expires. Both CI audit steps run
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

## Secrets and keys

The project stores no secret at GitHub: none for the repository, for an environment, or for
Dependabot, and no deploy key. A workflow uses the token that GitHub makes for one job, with the
rights in `tools/workflow_rights.toml`. The token ends with the job. Publication to PyPI uses the
identity of the workflow. So no stored value has to be renewed. `python -m
tools.check_action_pins` refuses a workflow or an action that reads any other secret.

The key that signs commits and the access to the accounts stay with the maintainer and never
enter the repository. A key that is lost, or that somebody else may have read, is withdrawn from
the account at once and replaced. A credential in a published commit counts as known to
everybody: it is withdrawn first, and then the file is repaired. `python -m tools.check_secrets`
refuses known forms of credentials in tracked files, and folders of a private machine, such as the
home of a person.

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
isolated lock, `requirements/semgrep.txt`, which pins Semgrep `1.190.0`.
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
  --python-version 3.11.5 --upgrade \
  --output-file requirements/semgrep.txt
```

Keep the canonical seven-line licence header above the generated header.
After regeneration, run the strict audit and install the entire hash-locked
security profile in a fresh environment, then run pip check and Bandit.

### Semgrep in its own environment

Semgrep `1.190.0` and the packages only it needs stay out of every other
profile, as the owner decided on 2026-11-23, because every Semgrep release
demands versions with published advisories. This one asks for `mcp==1.29.0` and
`wcmatch~=8.3`. `requirements/semgrep-overrides.in` names the repaired releases,
the lock is made with them, and the dependency audit reads this lock like every
other one. Semgrep's own metadata refuses the two versions, so the lock is
installed with `--no-deps`. The scanner tests show that Semgrep works with them.

**The repository policy scan** runs this Semgrep in a transient system service: no network,
a read-only file system with a private `/tmp`, no privileges, an explicit finite stack
limit, and metrics and the version check off:

```sh
sudo systemd-run --quiet --pipe --wait --collect --service-type=exec \
  --uid="$(id -u)" --gid="$(id -g)" --working-directory="$PWD" \
  --property=PrivateNetwork=yes --property=ProtectSystem=strict \
  --property=ProtectHome=read-only --property=PrivateTmp=yes \
  --property=PrivateDevices=yes --property=NoNewPrivileges=yes \
  --property=CapabilityBoundingSet= --property=LimitSTACK=8388608 \
  --setenv=HOME=/tmp --setenv=PATH="$PATH" \
  --setenv=LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" \
  bash tools/run_policy_scan.sh
```

`ProtectSystem=strict` leaves `/home`, `/root` and `/run/user` writable, and a hosted
checkout is below `/home`. `ProtectHome=read-only` closes them.

systemd can leave out an isolation that it cannot set up and report nothing, for example
in the service manager of an ordinary user. `tools/run_policy_scan.sh` therefore looks for
itself: it exits with status 2, before it reads a source file, when it finds an interface
other than `lo` or a workspace that it can write to.

- **The scanner tests** use the hash-locked `requirements/semgrep.txt`,
  installed into its own environment at `$pythonLocation/rigor-semgrep-venv`.
  The `semgrep` and `pysemgrep` entry points are copied into
  `$pythonLocation/bin` as regular files with mode `0755`, so the trusted
  executable checks and the adapter sandbox are the same as for any other
  installed tool. The audited interpreter cannot import Semgrep, and
  `python -m tools.check_semgrep_isolation` refuses a virtual environment, an
  importable `semgrep` module and any distribution that only the isolated
  lock pins.
- **One source.** The dependency audit guard requires exactly one Semgrep pin in the
  isolated lock, none in another lock, and no Semgrep image in the security workflow. The
  official image brings Semgrep's own versions of its packages, which `pip-audit` does not
  read; on 2026-12-24 they had 23 published advisories.
- **Advisories that no audit reports.** Some maintainers publish an advisory
  only in the repository of their package, and `pip-audit` does not know it.
  Five packages of this lock had such advisories in December 2026.
  `tests/test_repaired_releases.py` keeps the locks at the repaired releases, and a
  [weekly run](#advisories-in-the-repositories-of-the-packages) looks for new ones.

The security job uses Python `3.15.3` and installs the hash-locked security and
test profiles and the isolated Semgrep environment. Before dependency audits,
it exercises the actual clean scan, both repository-rule refusals and a missing
scanner through `tests/test_semgrep_runtime.py`, requiring 100% coverage of that
complete test owner. The dependency-waiver guard requires this unconditional
step, the isolation guard and the isolated policy scan.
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
