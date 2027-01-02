<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- An inventory reads the committed files of a repository in groups and no longer with one start
  of Git for each file. A repository of 598 files needs 22 starts of Git and not 1,214, and
  0.7 s and not 17 s. A program that Git or another tool starts reads only the input that it is
  given, and never what waits for the process that called it.
