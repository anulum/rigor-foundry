<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `SN002-unseeded-stochastic-test` knows every function of `random` and `numpy.random` that
  draws from the shared generator. It knew 11 of 21 and 11 of 47, so a test with
  `random.expovariate` or `numpy.random.exponential` and no seed passed unseen. An unseeded
  `numpy.random.RandomState()` is reported like `default_rng()`.
