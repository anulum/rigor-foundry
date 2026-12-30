<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor scan` reads GitHub Actions workflows and composite actions: an action that is not pinned
  by commit (`GA001`), untrusted text in a command (`GA002`) and a checkout of a pull request with
  the rights of its target (`GA003`). A file that it cannot read is named (`GV006`).
- `rigor scan` reads the Python cells of tracked Jupyter notebooks without starting a kernel. The
  rules for security, reliability and privacy apply to every cell, others by the folder. [The page
  on notebooks](https://github.com/anulum/rigor-foundry/blob/main/docs/jupyter-notebook-analysis.md) says which. A notebook that it cannot read is
  named (`GV005`).
