<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased changes
-->

- An audited repository's own Git configuration can no longer run a program
  during an audit. Every Git command RIGOR runs pins `gpg.program`,
  `gpg.ssh.program` and `gpg.x509.program` to a reserved path that does not
  exist, as it already pins the hooks path and the file-system monitor. Before,
  a repository that named its own signature verifier ran it whenever Git
  checked a signature, for instance for F20 or under `log.showSignature`, and
  that verifier could report any signature as good. The F20 signature status
  now uses the `ssh-keygen` found below the trusted Git roots. Without one, the
  status is unreported and F20 is a gap.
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
- The container image takes its Debian packages from the security snapshot of 24 December
  2026. Since 1.0.0 that brings repaired releases of OpenSSL (CVE-2026-107494,
  CVE-2026-124709), glibc (CVE-2026-136270), shadow (CVE-2026-150246), Zstandard
  (CVE-2026-124851), Kerberos, PCRE2, Perl, SQLite and libssh2. The base image stays pinned
  by its digest.
- The npm audit of the VS Code extension runs through a gate that accepts a finding only
  under an unexpired waiver in `.github/dependency-waivers.json`. A waiver names one advisory
  on one development-only lock path and version, resolved by exactly one direct development
  tool, and lasts at most seven days. The dependency-waiver guard refuses every other waiver,
  all Python waivers and expired ones.
  - The register holds no waiver. The TypeDoc 0.28.20 command calls a function that
    minimatch 11 made private (TypeStrong/typedoc#3150), so a program of the extension hands
    TypeDoc the source files, and no tool needs an affected minimatch any more.
- The development lock of the VS Code extension takes repaired releases of these packages. No
  package of the extension itself changes.
  - glob (GHSA-3g3m-2fjr-6pw4, GHSA-qxr8-q827-836c, GHSA-w4g8-mp59-hhc3,
    GHSA-c239-qjhw-c3qg), minimatch 11 (GHSA-g3hv-75wg-m249, GHSA-cf2h-pxjq-68xw,
    GHSA-c859-jr93-m5j4, GHSA-j45f-28x4-x885), cross-spawn
    (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh), parse5 (GHSA-wp8c-jm64-5g84) and semver
    (GHSA-rfgr-cjwv-66j6). js-yaml (GHSA-2883-xcg3-v3hh) is no longer in the lock.
  - `@isaacs/nonrecursive-glob-match`, brace-expansion, path-scurry, flatted, markdown-it and
    linkify-it, whose advisories the npm audit does not report.
  - A test holds the overrides, so no other package can take an affected copy.
- Semgrep and the packages that only it needs have a lock and an environment of their own,
  because every release of Semgrep pins dependencies with published advisories.
  - The repository policy scan and the scanner tests use this lock. The scan has no network, a
    read-only file system and no privileges, and it refuses to start when it finds a network
    or a workspace that it can write to.
  - `requirements/semgrep-overrides.in` puts repaired releases in place of the versions that
    Semgrep asks for, so the lock installs with `--no-deps`. `make lock` makes it with `uv`, as
    pip-tools cannot replace a version that a package demands.
  - starlette, python-multipart, bracex and wcmatch end eight advisories that stand only in
    the repositories of these packages. python-dotenv 1.2.5 repairs GHSA-3f4c-pq79-c39p
    (CVE-2026-142609, high). No check of this repository calls the affected command.
  - anyio 4.17.0 repairs GHSA-g36m-r6gw-cj73 and GHSA-rj4j-hmqp-rh3q: a single path given to a
    process call went through the shell, and a link could take the place of a local socket.
- The hash-locked requirements take filelock 4.7.0, which repairs GHSA-fmp2-7mgr-gp5h, and
  mkdocs-material 9.8.3, which repairs two advisories of a plugin that the site does not use.
- The pinned Trivy is a release with Go's mitigation for CVE-2026-111943, which distrusts
  certificates.
- `SECURITY.md` says what the waiver manifest may hold: short waivers for development
  packages of the extension's npm lock. It said that the manifest is empty.
