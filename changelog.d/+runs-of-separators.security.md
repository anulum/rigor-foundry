<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The separate environment of Semgrep uses wcmatch 13.0.3, which ends GHSA-59c9-8cvm-25mj
  (medium): a path with many separators in a row took very long against a pattern that ends in
  `**/`. The Python package does not contain wcmatch.
