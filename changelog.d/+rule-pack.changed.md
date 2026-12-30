<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- **Rules:** The rule pack is `rigor-foundry/1.33.0`; 1.0.0 had 1.17.0. A scan can list new
  candidates from the rules for lockfiles (`SC003` to `SC013`), for GitHub Actions (`GA001` to `GA003`, `GV006`)
  and for Jupyter notebooks (`GV005`). The earlier rules find what they found: on the tree of
  1.0.0 and on one of December 2026 both versions list the same candidates with the same
  identifiers.
- **Reports:** The audit report has schema `1.4`. The new field `related_anchors` holds a second exact place
  of a candidate, such as the line of `go.mod` that asks for a version which `go.sum` does not
  list. SARIF exports it as `relatedLocations`. `rigor report-diff` still reads reports of
  schema `1.3`.
