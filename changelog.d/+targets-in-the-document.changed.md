<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- COMPLIANCE.md lists the external standards that a repository holds only as targets, each as open
  or not applicable yet. They stand apart from the claims. The input of `rigor release-stage`
  needs the field `targets`, which `rigor release-export` fills in, and the predicate of the
  conformance statement holds it. So does `rigor_foundry.conformance.ConformanceMetadata.__init__`
  as a required argument. A statement that was made without the field is refused.
