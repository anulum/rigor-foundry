<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor import-sarif` (provisional) imports one SARIF 2.1.0 file of CodeQL, Semgrep, Trivy or
  ARCHITECTURA into a report of its own. The import belongs to one commit and has limits for the
  whole file. Each result becomes an `unreviewed` candidate at a tracked file, an observation, or a
  skip with its reason. The audit report, the rules and the SARIF export stay as they are.
- `rigor import-sarif --execute` runs Semgrep itself in the sandbox on the tracked content and
  imports its result as `executed`. A second file binds the result to that run, and
  `rigor verify-import` checks that both belong together. It needs Linux.
- Every SARIF rule has a full description, help and a link to
  [the rule catalogue](https://github.com/anulum/rigor-foundry/blob/main/docs/rule-catalogue.md). 23 rules relate to one entry each of CWE List 5.0, as
  `relevant` and never as `equal`. An unmapped rule claims no CWE.
- A workflow uploads the audit of this repository to GitHub code scanning on every push to `main`.
