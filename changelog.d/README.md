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
- Write for somebody who has the newest release. A `changed`, `deprecated`, `fixed` or `removed`
  entry is about something that this release has. When you change something newer, edit the
  entry that adds it.

`python -m tools.check_changelog` builds the next section without writing it. It refuses an
unknown kind, a file without a list, a near link, and an entry that somebody wrote into
`CHANGELOG.md` directly. It also refuses an entry about a change whose first sentence names a
command or a module that the newest release does not have; for that it needs the tag of the
release, as soon as there is such an entry. The quality workflow and the local preflight run it.

## Make a release

Set the version in `pyproject.toml`, `src/rigor_foundry/version.py`, `CITATION.cff`,
`codemeta.json` and `.zenodo.json` first, then run:

```bash
python -m pip install --no-build-isolation --no-deps -e .
python -m tools.check_metadata
python -m tools.render_sarif_fixtures
python -m towncrier build --version X.Y.Z --date YYYY-MM-DD --yes
python -m tools.check_changelog --release X.Y.Z
```

The first command installs the package again, because tests read the version of the installed
one. The second compares the five places. The third renews the expected reports, which name
the version. The fourth writes the section and removes the fragments. The last one fails when
a fragment is left or the version has no section. The release workflow repeats it for the tag,
and the section becomes the text of the release on GitHub. GitHub takes 125,000 characters
and shows each line end as a line break. So `--notes FILE` joins the lines of an entry, and a
fragment holds no code block. When the section is longer, the text holds the first sentence of
each entry and a link to the whole section. So let the first sentence say what changes.

Read the section once beside the release before. Each new command, dependency and extra needs
an entry, and so does a changed licence.

Search the pages for the version before (`git grep -nF 'A.B.C' -- '*.md'`). The install command
in `README.md` must name the new one, or the check of the wheel refuses the build. Read each
other place: some speak about the release before and stay.

Push the release commit to `main` and wait until its hosted checks are green. Then push the
tag. The release workflow asks for these checks first and builds nothing when one is missing,
still runs or failed; [the page on validation](../docs/validation.md#hosted-checks-before-a-release)
names them. When it has made the draft, read it and publish it:

```bash
gh release edit vX.Y.Z --draft=false --latest
```

For a release of an older line say `--latest=false`, or GitHub may show it in place of the
newer one. The container workflow stops when that happened.
