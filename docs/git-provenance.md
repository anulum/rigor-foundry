<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — Git command provenance and resource bounds
-->

# Git command provenance and resource bounds

`rigor_foundry.git_provenance.GitRunner` runs Git through an inspected,
descriptor-pinned executable. Its trust policy selects executable roots and a
supported version interval. A command of its own checks the content and the filesystem
identity of the executable before and after it runs. In a series the content is checked
at both ends, and each command checks the identity. Ambient `PATH`, global and system Git
configuration, replacement objects, optional locks and interactive credentials do
not select the command.

No program that the configuration of the repository names runs. Reserved settings disable
hooks, filesystem monitors and signature programs. The names of content filters
(`filter.<name>`) are free. Before a command that compares or writes files, the runner
therefore asks which ones the repository and its checked-out submodules configure, and gives
each of them an empty command. A repository with more than 1,000 such settings is refused.

- Git then compares the plain bytes. A file whose filter would change it counts as changed
  when Git has to read it again, for example after its time has changed.
- Files of Git LFS are the exception. Such a file counts as unchanged when its size and its
  SHA-256 are the ones that its pointer in the index names.
- No command opens a connection. In a partial clone Git would fetch a missing object, with
  the program that the configuration names for it; here the command fails. An explicit
  `fetch` may read a local file, such as a bundle.
- A caller that asks Git for a patch passes `--no-ext-diff` and `--no-textconv`. No command of
  RigorFoundry asks for one.

Git runs a command such as `git status` again in every submodule that is checked out, and there
again. When a submodule leads back to a folder in which Git has been, for example through a link
to `.`, this never ends by itself: each process waits for the next one until the system allows no
more. The runner walks the submodules first. Before such a command starts, it refuses a
repository in which one leads back, in which they are nested deeper than 32 levels, or that has
2,000 of them or more.

A command of its own hashes the program twice, which takes longer than most commands.
`with runner.series():` hashes it once before and once after all commands of the block.

- Each command in between still opens every part of the path without following a link, runs the
  file that it opened, and looks at the file and at the path again afterwards. It refuses another
  object, size, mode or link count, and a file that was written or changed since it was hashed.
- What the commands gave may be used once the block has ended without an error. A program that
  was replaced in between makes the end refuse, also after an error of the caller.
- Between the two hashes the series relies on the file system, which gives a file a new time of
  change at every write. To set that time back takes the rights of an administrator, through the
  clock or the disk itself. Such a change is found only at the end, after the commands have run.
- The series belongs to the thread that began it. Another thread with the same runner keeps the
  full proof for each command, and so does each command on Windows. When a second thread begins a
  series on that runner, the commands of the first one return to the full proof.

Executable inspection opens the leaf with nonblocking I/O before checking its
actual descriptor type. A FIFO cannot block that regular-file check.

The public `run(cwd, *arguments, check=True, timeout_seconds=300,
output_limit=8388608, standard_input=b"")` method uses the shared streaming process runner.
A command gets exactly the input that the caller gives, or none, and never the input of this
process. Its output
ceiling counts standard output and standard error together. It is checked during
reading; an over-limit result raises rather than returning a truncated inventory.
Exactly the permitted number of bytes succeeds. Version discovery has a separate
4096-byte ceiling. Timeout and output limits must be positive integers; boolean
values are refused.

The command deadline covers output collection and waiting for the leader after
its pipes close. On timeout or output exhaustion the runner terminates the
process group and reaps its leader. No shell interprets the arguments. Standard
output and standard error remain bytes, including binary Git objects and NUL
separators. `check=False` returns a bounded nonzero result; `check=True` raises on
a nonzero exit without including the command's output in the exception message.

```python
from pathlib import Path

from rigor_foundry.git_provenance import GitRunner

runner = GitRunner()
result = runner.run(
    Path.cwd(), "ls-files", "--stage", "-z", output_limit=1024 * 1024
)
index_bytes = result.stdout
```

Callers supply an output budget appropriate to their admitted inventory and
parse the complete result. These limits do not establish inventory completeness,
source-access permission, snapshot atomicity, policy admission or native-effect
authority. Descriptor execution requires an available `/proc/self/fd` or
`/dev/fd`; the process-group implementation requires POSIX process facilities.
