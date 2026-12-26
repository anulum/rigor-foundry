<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` gives `check` where a row depends on a fact that the snapshot does not
  hold. Such a fact counted as "no" before: with a release tag and no word about PyPI, R21
  was `n/a` and R05 a `gap`, and F11 was met when nobody had read the branches.
- `None` stands for a fact that was not read. It is the default of `pypi_published` in
  `rigor_foundry.tier0_repository.Tier0Snapshot.__init__` and in
  `rigor_foundry.tier0_audit.audit_repository`, and of every setting but `present` and
  `visibility` in `rigor_foundry.tier0_repository.RemoteFacts.__init__`.
