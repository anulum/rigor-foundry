<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `make typecheck` and the local preflight check the types with the packages of the Python
  that runs them. The second type checker looked only in `./.venv` and at the `python` of
  `PATH`, so it found no package in an environment elsewhere, such as the one of the
  development container.
