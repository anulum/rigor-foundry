<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The four fuzz targets reach their parsers. They changed random bytes, which are hardly ever
  a JSON object, so ten million inputs covered 31 to 36 points of each target. They now change
  the values of a record that the parser accepts and cover 55 to 724 points in one minute. The
  `Fuzz` workflow fails when a target covers less than its floor.
