<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor plan-admission` refuses a blocking finding, a patch that does not replace one
  whole item, an item of a namespace that the change set does not name, and base
  definitions that differ from the graph before the change. It needs
  that graph as `--prior-definitions`. `rigor_foundry.plan_admission.emit_plan_admission`
  takes both as `findings` and `prior_definitions`, and the new module
  `rigor_foundry.plan_evaluation` holds the checks.
