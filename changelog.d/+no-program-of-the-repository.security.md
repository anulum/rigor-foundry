<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- An audit no longer starts programs that the audited repository names in its own Git
  configuration. Release 1.0.0 started two kinds of them, for example in `rigor scan`, with the
  rights of the person who runs the audit: a content filter (`filter.<name>`) when Git had to
  compare a tracked file again, and the program for a connection (`core.sshCommand`) when an
  object was missing and the repository called itself a partial clone.
  [GHSA-4q38-vm58-w99f](https://github.com/anulum/rigor-foundry/security/advisories/GHSA-4q38-vm58-w99f)
  describes it and names a workaround.
  - A clone does not bring such a configuration along. This concerns a folder that came in
    another way, such as an unpacked archive or a shared directory.
  - Filters of submodules and programs for signatures are switched off too, and the GitHub Action
    no longer starts a filesystem monitor of the repository in its check of the output paths.
  - A file that a filter would change counts as changed when Git has to read it again. A file of
    Git LFS does not, when its bytes are the ones that its pointer names. An audit of a partial
    clone no longer fetches a missing object: it says that the command failed.
