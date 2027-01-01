<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor` loads the modules of the command that it runs and no others. `rigor --version`,
  `rigor contract` and the general help start in about a ninth of the processor time that they
  needed before, and `rigor scan` in less than half. Every command, option, line of help and
  message is the same.
