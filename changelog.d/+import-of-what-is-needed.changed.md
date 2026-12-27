<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `import rigor_foundry` loads its public names at their first use. An import of one module,
  such as `rigor_foundry.plan_admission`, no longer loads the scanner and the command line.
  The names, their objects and the modules they come from are the same as before.
