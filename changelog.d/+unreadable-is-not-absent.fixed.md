<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- On Python 3.14 and later, a scan is refused when a tracked file lies in a folder that may not be
  searched, as on every earlier version. It reported the file as deleted and went on without it.
  The checks for local grafts, for stored records and for existing outputs make the same
  difference between an absent path and one that cannot be looked at.
- A repository whose review ledger is a folder is refused by `gate` instead of being judged
  without any review.
