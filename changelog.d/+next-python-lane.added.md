<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A weekly job runs the tests of the package on CPython 3.16, which is still a prerelease, and
  compares them with CPython 3.15. The tests that need `cryptography` are left out on both,
  because one of its dependencies does not build on 3.16 yet.
