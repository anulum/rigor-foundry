<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased changes
-->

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
  2026-12-28 and on 2026-12-26 until 2027-01-02. TypeDoc 0.28.20 is still the
  newest release, minimatch has no patched 10.x release, and the upstream fix
  (TypeStrong/typedoc#3177) is open and unreleased.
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
