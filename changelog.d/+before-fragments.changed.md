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
- The `native` extra accepts tree-sitter 0.27.
- The commit message guard reports a subject longer than 72 characters as a note and accepts
  the commit.
- The README ends with the PROTOSCIENCE logo above the ANULUM "aaa" mark and the Fortis Studio
  logo. `docs/assets/brand/` holds the owner's brand kit, and `REUSE.toml` states its licence. The
  images load from full addresses, so they also show on PyPI.
- The development of the VS Code extension moves from Node.js 22 to Node.js 26.15.1, the current
  release with long-term support.
- `rigor report-diff` emits schema 1.1 and reports related-anchor changes
  for retained candidates when both inputs use audit report 1.4. Historical
  report-diff 1.0 records still replay with their original digest.
- `rigor sarif --profile github-code-scanning` emits a GitHub code-scanning
  profile of the SARIF export with only reviewed `valid` results, declared counts
  of the omitted states and the canonical document's digest. It refuses GitHub's
  documented upload limits, and more than 5,000 results, before writing anything.
  The default export is unchanged.
