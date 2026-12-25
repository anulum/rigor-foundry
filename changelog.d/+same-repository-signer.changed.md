<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The release gate no longer reports a variant that awaits an equivalence decision. A call of
  a build workflow in the released repository qualifies or is unclassified, so
  `rigor_foundry.standards_release_workflow.L3_VARIANT` is gone; the new class is
  `rigor_foundry.standards_release_workflow.SAME_REPOSITORY`.
