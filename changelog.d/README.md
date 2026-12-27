<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — how to record a change for the next release
-->

# Change fragments

A commit that changes something for a user, an operator or a contributor records it here in
a file of its own. A release collects the files with
[towncrier](https://towncrier.readthedocs.io/) into its section of `CHANGELOG.md` and
removes them. Two changes then never meet in the same lines.

## Write a fragment

- Name the file `+<words-with-hyphens>.<kind>.md`. The plus sign says that no issue number
  belongs to it.
- The kind is `added`, `changed`, `deprecated`, `removed`, `fixed` or `security`.
- Begin with the header of seven lines that every page here has, then an empty line.
- Then write the entries as a list, as they shall stand in the changelog: what changes for
  the reader, without names of people, tools of the authors or internal work.
- Give a link its full address. A release moves the text into another folder.

`python -m tools.check_changelog` builds the next section without writing it. It refuses an
unknown kind, a file without a list, a near link, and an entry that somebody wrote into
`CHANGELOG.md` directly. The quality workflow and the local preflight run it.

## Make a release

Set the version in `pyproject.toml` first, then run:

```bash
python -m towncrier build --version X.Y.Z --date YYYY-MM-DD --yes
python -m tools.check_changelog --release X.Y.Z
```

The first command writes the section and removes the fragments. The second fails when a
fragment is left or the version has no section. The release workflow repeats it for the tag,
and the section becomes the text of the release on GitHub. GitHub takes 125,000 characters
and shows each line end as a line break. So `--notes FILE` joins the lines of an entry, and a
fragment holds no code block.
