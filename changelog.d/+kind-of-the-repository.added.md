<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The repository profile has a second version, `rigor.standards.repository-profile.v2`, with
  the optional field `kind`, such as `website`. It takes only the names that the conditions
  of the pinned registry compare the kind with, so a typing error is refused and not read as
  "the rule does not apply". The first version stays as it is and states no kind.
