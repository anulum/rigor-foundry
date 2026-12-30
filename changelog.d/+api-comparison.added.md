<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `python -m tools.check_api_breaks` compares the public Python API with a base commit and
  refuses a break that no changelog entry names. A stable name breaks only with a new major
  version. A name that no release has yet may change without an entry.
