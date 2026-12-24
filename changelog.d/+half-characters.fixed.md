<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A policy, report, candidate or review whose JSON spells half of a character, such as
  `"\ud800"`, is refused with a message that names the field. A policy and a review were
  accepted in many places until now, although no file can hold such a text, and a report
  ended in the error text of Python's codec.
