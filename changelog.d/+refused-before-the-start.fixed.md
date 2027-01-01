<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The VS Code extension refuses a conversation with a native Windows program that has no first
  request before it opens the program. It started the program first and ended it then.
- The VS Code extension starts no native Windows program once the time limit has passed, and
  refuses a command line that is too long for Windows before it opens anything.
