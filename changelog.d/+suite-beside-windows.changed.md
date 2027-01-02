<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The hosted test suite starts as soon as its plan is written and no longer waits for the
  Windows and macOS jobs. The tests that read the Windows records run in the job that downloads
  them, now on every supported interpreter with the record of that interpreter.
