<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A repository whose submodule leads back to a folder above it, for example through a link to
  `.`, made `git status` start itself again and again, until the system allowed no further
  process. An audit of such a repository could take all processes and much memory of the
  machine. It is refused now before the command starts, and so are submodules that are nested
  deeper than 32 levels and 2,000 submodules or more. A clone does not have such a link, but a repository that somebody
  hands over as a folder can. 1.1.0 and older versions are affected.
