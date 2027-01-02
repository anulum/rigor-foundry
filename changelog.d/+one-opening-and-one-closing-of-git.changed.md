<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- Git inputs, files and directories of an inventory are read once at the beginning and once at
  the end of an observation, however many observers need them. A task context of a small
  repository starts Git 26 times and not 176 times and takes 0.7 s and not 5.2 s.
