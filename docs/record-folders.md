<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — the file that names the record folders of each project
-->

# Record folders of registered projects

A project registry can declare a consumer of the kind `coordination-resolver`. Its file
names two folders for each registered project, one for the session logs and one for the
handovers. RigorFoundry computes the contents from the registry, so a caller neither
supplies nor changes them.

```json
{
  "schema_version": "gotm-project-coordination-resolver.v2",
  "projects": [
    {
      "project_id": "PROJECT-A",
      "owning_group_id": "GROUP-A",
      "sessions_path": "<coordination folder>/session_logs/GROUP-A/PROJECT-A",
      "handovers_path": "<coordination folder>/session_handovers/GROUP-A/PROJECT-A"
    }
  ]
}
```

A path says where the records of a project stand or will stand. It is no proof that the
folder exists.

## What a cutover checks

`python -m tools.project_registry_cutover` compares the folders with the registry before
it writes anything, with and without `--apply`:

- The folder of each area and of each registered group has to exist as a real directory.
  Otherwise the cutover is refused, and the message names the folder. A link does not
  count.
- A project without a record folder is listed and not refused. The cutover creates no
  folder.
- A folder that belongs to no registered group or project is listed too. The records of a
  project can stand under another spelling of its name, and then both lists show it.

Both lists are information for the operator. They stand in the output of the command, not
in the installed file. A registry without this consumer names no folders, and nothing is
compared.

## The earlier version

In `gotm-project-coordination-resolver.v1` the caller supplied the contents. Such a file
is still read as the state that a cutover replaces or a recovery restores. It is refused
as a candidate, also in the snapshot of an interrupted cutover: finish that cutover with
the release that began it. Every other version is refused. The activation of a project
memory changes no such file, so replace the earlier version by its own cutover first.

A registry with a deployment profile names its own layers. It cannot declare this
consumer yet.

## Who reads the file

RigorFoundry writes the file and checks it, but no part of it reads a path from there. On
2026-12-23 a search of the repositories of its own project group found no other reader.
Repositories of other groups were not searched.
