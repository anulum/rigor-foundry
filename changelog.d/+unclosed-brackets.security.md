<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The development tools of the VS Code extension use minimatch 11.0.33, which ends
  GHSA-58cg-cf7x-xrp8 (medium): a pattern with a sign such as `*` and many unclosed brackets took
  time that grew with the square of its length. Neither the extension nor the Python package
  contains minimatch.
