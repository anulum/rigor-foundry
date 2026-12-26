<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased changes
-->

- The pinned tools are Trivy 0.77.0, OSV-Scanner 2.8.1, Typos 1.53.0, Buildx 0.39.1
  with BuildKit 0.35.2, and the CodeQL bundle 2.27.7. The workflows use
  `actions/checkout` 7.0.1.
- The runtime range of `cryptography` is now `>=50,<52`, and the locks install 51.0.1.
- The Python locks hold the newest compatible releases of 2026-12-15, seven days old
  or more.
- `make lock` also makes the lock of the Windows tests, from its own input file
  `requirements/test-windows.in`. It lacked pydoclint and the format checkers. The `uv`
  that makes the Semgrep lock is pinned in the CI lock.
- The `native` extra accepts tree-sitter 0.27, which the checks have run with since
  2026-12-14. A test now refuses a dependency or an extra in `pyproject.toml` that
  does not admit the locked version.
- `rigor tier0-audit` starts the core rows C01 to C50 at first-party source in any
  language it knows, and no longer only at a `[project]` table.
  - A repository with code and without that table goes from 50 `pending` cells to `gap`,
    `check`, `n/a` or `y`. Its code did not change; the rows were not evaluated before.
  - A row whose marker does not know one of the languages is `check`, never `y`. C15,
    C25, C27 and C33 are `n/a` without Python code. C01, C46 and C47 are `check`
    where `pyproject.toml` only configures tools and nothing declares a package. They are
    `n/a` where neither is the case, also beside code in another language.
  - Scaffolds stay `pending`: documentation, licences, CI files, tests alone, vendored
    or generated code and bare package markers start nothing.
  - A source file too large to read (above 8 MiB) counts as source, unless its path
    takes it out.
  - A repository with a `[project]` table keeps every cell. Known limit: its code in
    other languages is not judged by these rows. The result names the languages that
    each row leaves out.
- An executed SARIF import no longer launches through util-linux `prlimit`.
  - Bubblewrap reports its sandbox child on an info descriptor and waits on a block
    descriptor. RigorFoundry confirms that child as Bubblewrap's own, the first
    process of the new process namespace. It sets the child's soft and hard
    file-size limits to the SARIF limit plus one byte, and only then lets the tool
    start.
  - A child that is not reported by the run's deadline, cannot be confirmed or
    cannot take the bound is ended before the tool starts. Such a run is refused as
    `bound-unconfirmed`.
  - Binding records name the launch vector `rigor-foundry-bwrap-v2`, with the
    attested Bubblewrap's identity and `cap_method: parent-prlimit`.
  - Records with `rigor-foundry-prlimit-bwrap-v1`, written by earlier runs, still
    verify by their own fields. A record that mixes the two versions is refused.
  - The provisional `launcher_provenance` module and its schema are removed.

- The audit's row C23 now checks for Ruff D with the NumPy convention and a
  pydoclint CI step. The checker recognises direct commands, Python
  wrappers and module-based visitor checks with recorded rule ceilings.
  The marker describes committed configuration. Actual counts and
  enforcement depend on the CI run.

- The descriptive naming guard accepts the FIPS 204 ML-DSA class names
  (`MLDSA44`, `MLDSA65` and `MLDSA87` followed by the key kind) as standard
  identifiers. A planning code on the same line, or one that only resembles them,
  is still refused.
- The header guard refuses an AGPL-3.0-or-later path in `REUSE.toml` that names
  no repository file, so a renamed hybrid module cannot leave a stale
  declaration behind. The metadata guard refuses a `License ::` classifier
  beside the PEP 639 licence expression, whatever the build backend accepts.
- The commit message guard reports a subject longer than 72 characters as a
  note and accepts the commit. The length is a guideline for readable history;
  a Conventional Commits prefix, vendor-neutral attribution and the Seat
  trailer still refuse a commit that breaks them.

- The README's header image and closing logos load from absolute
  `raw.githubusercontent.com` URLs, so they also render on PyPI, where the
  README is shown without the repository's `docs/assets/`. The GitHub Actions
  security and lockfile integrity paragraphs, which later changes had appended
  after the logo block, now close the Command surface section with the other
  scanner guides.

- The README ends with the PROTOSCIENCE logo above the ANULUM "aaa" mark and
  the Fortis Studio logo, at fixed heights, before the text and data mining
  reservation; the earlier block showed only the ANULUM company logo and Fortis
  Studio. `docs/assets/brand/` carries the owner's brand kit (PROTOSCIENCE, the
  ANULUM "aaa" mark and the AGENTIC emblem and logo, in colour and white) as
  byte-identical copies with `SHA256SUMS`. REUSE.toml licenses the kit and the
  README logos as owner-supplied marks.

- The editor toolchain moves from Node.js 22.23.3 to Node.js 26.15.1, the
  current long-term support release. The editor, security and SBOM workflows,
  the workflow policy and the development documentation name the same version.
  Windows native payloads record the Node.js version that built them, so the
  first build after this change records 26.15.1.

- `rigor report-diff` emits schema 1.1 and reports related-anchor changes
  for retained candidates when both inputs use audit report 1.4. Historical
  report-diff 1.0 records still replay with their original digest.

- `rigor sarif --profile github-code-scanning` emits a GitHub code-scanning
  profile of the SARIF export with only reviewed `valid` results, declared counts
  of the omitted states and the canonical document's digest. It refuses GitHub's
  documented upload limits, and more than 5,000 results, before writing anything.
  The default export is unchanged.
