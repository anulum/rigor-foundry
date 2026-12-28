<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` finds an RO-Crate also among the files of the newest release, not only in
  the tree. The new snapshot schema `rigor.tier0.snapshot.v3` may name those files in
  `remote.release_files`, and `python -m tools.capture_release_facts` writes it. The schemas `v1`
  and `v2` are read as before. A file whose name only ends like the descriptor of a crate, such as
  `micro-crate-metadata.json`, no longer counts as one.
