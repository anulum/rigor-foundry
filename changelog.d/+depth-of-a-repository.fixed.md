<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A scanned repository no longer decides how deep the scanner nests its own calls. A scan ended
  with an error when about 1,000 modules import each other in a row. They are followed to the
  end now, and so are tables of Pixi tasks that are nested that deeply.
- The time to compare a folder with a member glob of a Cargo workspace grows with the length of
  both. Each further `**` used to multiply it: a glob with seven of them needed 1.5 seconds for
  one folder 24 levels deep, and needs less than a millisecond.
