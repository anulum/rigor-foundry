<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor release-export` and `rigor release-stage` make the documents of a repository without a
  package. Version and licence come from `CITATION.cff` and have to be the same in
  `codemeta.json`, and `codeRepository` there gives the name. The statement holds the digests of
  both files. A repository with a `[project]` table or a root `Cargo.toml` is read as before. Any
  other manifest of a package, in any folder but `.github`, is named and stops the export.
