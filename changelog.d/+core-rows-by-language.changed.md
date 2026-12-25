<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The evaluation of the core rows by language is in its own module,
  `rigor_foundry.tier0_core_languages`. These names moved there and are gone from the
  module of the rows:
  - `rigor_foundry.tier0_rules_c.evaluate_core_rows`
  - `rigor_foundry.tier0_rules_c.source_status`
  - `rigor_foundry.tier0_rules_c.LANGUAGE_MARKERS`
  - `rigor_foundry.tier0_rules_c.PYTHON_MARKERS`
  - `rigor_foundry.tier0_rules_c.PYTHON_PRACTICES`
- `rigor_foundry.release_claims.ClaimFacts.__init__` needs the languages of the source, so
  that a claim can name those that its rows judge.
