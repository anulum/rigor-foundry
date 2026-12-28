<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The development locks take pymdown-extensions 14.1, which ends four advisories about
  endless or very slow processing of crafted Markdown (GHSA-f37v-jhx3-fwrv and
  GHSA-rqp6-q632-qw36, high; GHSA-prvm-5m5m-wh9v and GHSA-w87c-rh4m-rw6g, medium). The theme
  of the documentation asks for the package. The site switches on none of its extensions,
  and no released package of RIGOR contains it.
