<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `GitRunner.series()` hashes the Git program once before and once after all commands of a block.
  `tier0-audit` and `standards-audit` use it. Each command still refuses a program that was
  replaced, written, linked or given other rights since. With the files read once, the audit of
  this repository takes 4.9 s and not 19.5 s and gives the same result.
