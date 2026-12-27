<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The editor lock takes markdown-it 14.4.1, which repairs GHSA-jjvp-r8pp-c49x (high): the
  affected release needs quadratic time for the labels of links and images. Only TypeDoc uses
  it, to build the documentation of the extension from our own source files. The packaged
  extension does not contain it. The npm audit does not report the advisory.
