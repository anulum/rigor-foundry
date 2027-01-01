<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor scan` is faster on Python code. The rule that looks for calls of `print` read the scopes
  of a file again for every call; it now reads each scope once, and only for calls that can
  reach `print`. The findings are the same. On this repository the scan needs a third of the
  processor time that it needed before.
