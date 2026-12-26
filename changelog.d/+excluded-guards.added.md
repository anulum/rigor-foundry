<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `python -m tools.check_registers`, a pre-commit hook, needs an entry in
  `coverage-residuals.json` for each guard that a comment takes out of the coverage
  measurement, and the comment for each entry about a guard that no input reaches.
