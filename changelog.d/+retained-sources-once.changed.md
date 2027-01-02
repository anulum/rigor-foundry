<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A retained source is parsed once and read once at each end of an observation. A task context
  of a small repository reads its eight sources 16 times and not 132 times.
  `RetainedContextSource.observe` returns the target with the reference and the snapshot, and
  `ObservationScope.derived` computes once what follows from the reads of a scope. With the Git
  program proven once, the context takes 0.23 s of processor time and not 0.86 s.
