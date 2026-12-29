<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The Windows part of the VS Code extension uses Koffi 3.6.0. The earlier release 3.3.5 ends
  the whole process when a member of a structure gets a value of the wrong type, and when
  the limit of callbacks is reached. On Windows it can also crash when calls and callbacks
  are nested deeply.
