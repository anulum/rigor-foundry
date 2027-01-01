<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor release-export` now requires the work definitions, the public service key and the
  repository register. It checks signed completion receipts against the audited history,
  lists uncovered commits and refuses production exports.
  Callers of `rigor_foundry.release_export.ReleaseFiles.__init__` pass `definitions`,
  `service_key` and `repositories` by name. The optional standards profile keeps its
  position. Use `export_release` to derive the result. Direct callers of
  `rigor_foundry.release_export.ReleaseExport.__init__` must now name both
  `uncovered_commits` and `unchecked_repositories`.
