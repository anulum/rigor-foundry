<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The VS Code extension takes the program that it starts (`rigorFoundry.executable`) from the user
  settings only. Before, the settings of the opened repository could name another one. The
  extension never ran in Restricted Mode, so this concerned a folder that the user had trusted,
  for example to scan it.
