<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A release of a Python package whose name differs from its repository, such as `example-atlas`
  in `example/atlas`, can be exported and staged. A source link under `[project.urls]` in the
  committed `pyproject.toml` has to name the repository. Until now only a Cargo package could
  have another name than its repository. Where the links of a Cargo package name another
  repository than the document, the generator now stops.
- `rigor_foundry.addendum_g.project_key` moved to `rigor_foundry.release_identity`.
