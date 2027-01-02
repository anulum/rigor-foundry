<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `tier0-audit` and `standards-audit` ask Git once for the content of a committed file, where many
  rows asked for the same file again, and read the files of the first rows in groups. Every
  content is hashed against the object that the tree names, which no read of a single file did.
