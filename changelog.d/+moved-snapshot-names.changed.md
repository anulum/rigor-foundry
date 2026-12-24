<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The reader of a settings snapshot has its own module, `rigor_foundry.settings_snapshot`.
  It holds what were `rigor_foundry.tier0_audit.SnapshotSource`,
  `rigor_foundry.tier0_audit.parse_snapshot_source`,
  `rigor_foundry.tier0_audit.TIER0_SNAPSHOT_SCHEMA` and
  `rigor_foundry.tier0_audit.TIER0_SNAPSHOT_V2_SCHEMA`.
- `rigor_foundry.addendum_g.declared_paths` needs the bytes of the committed
  `pyproject.toml` in the new argument `manifest`.
