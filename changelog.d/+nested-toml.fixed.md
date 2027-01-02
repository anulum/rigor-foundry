<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A TOML file whose tables and arrays are nested deeper than 128 levels counts as malformed; each
  part of a dotted key is a level. One such `pyproject.toml`, `Cargo.toml` or lock file used to end
  `rigor scan`, `rigor lockfile-integrity` and `rigor tier0-audit` with "maximum recursion depth
  exceeded" or "Stack overflow", without a result and without the name of the file.
