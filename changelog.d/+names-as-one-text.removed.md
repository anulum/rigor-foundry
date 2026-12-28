<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor_foundry.tier0_view.Tier0View.names` is gone, and with it the parameter of that name in
  `rigor_foundry.tier0_view.Tier0View.__init__`. The field held all file names as one text;
  `committed.files` holds the same names one by one.
