<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` finds three practices that a repository keeps in a script or a lock: a lock
  of the lowest versions that a hosted job installs (C20), Vulture or Pyright started by a Python
  script as a module (C24, C25), and notebooks executed by a script that a hosted job starts
  (C30). Each was a gap before.
