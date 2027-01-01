<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- Rows C01, C08, C46 and C47 of `rigor tier0-audit` are `n/a` in a repository that holds no
  package, with the reason under `row_notes`. They were `check` beside a `pyproject.toml` that only
  configures tools. They are `check` for code in the place of a package that nobody declared,
  also without a `pyproject.toml`.
