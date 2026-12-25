<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor oscal` exports assessments that were reviewed. Every `pass` and every
  `accepted-risk` was refused until now, because the command had no way to name the trust
  store with the keys of the reviewers. `--review-trust-store` names it and may be given
  several times; the signatures are verified again before the export.
- The page about compliance maps says what the count of independent reviewers can tell and
  whom the maker of a trust store has to enrol.
