<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — repository Git input observations
-->

# Repository Git input observations

The provisional `observe_repository_git_inputs` Python API reads an explicitly
selected Git worktree with a full baseline commit ID, an actual `GitRunner` and
an explicit `PolicyReadBudget1`. It retains a no-follow directory descriptor
during the read. Git runs from that retained directory, rather than discovering
a containing repository from an arbitrary caller path. A subdirectory or symlink
root refuses.

The returned `RepositoryGitInputs` keeps the baseline commit and tree, current
HEAD and tree, SHA-1 or SHA-256 object format, complete recursive baseline modes
and object IDs, every current index stage, nonignored untracked paths, original
NUL-delimited status output and executable provenance. Unresolved index stages
remain visible. They are not coerced into a stage-zero inventory. Deleted or
renamed baseline paths remain in the baseline entries.

Each command enforces a streaming output ceiling. The transaction also counts
all command outputs against its total byte budget. A complete observation at the
opening and another one at the closing must agree, and the canonical root must
still name the retained directory object. These checks detect disagreement; they
do not establish an atomic filesystem snapshot.

Git answers some questions by name: what HEAD is, what the index holds, what is
ignored. Both observations therefore also keep the identity of the files in which
these answers stand: HEAD, the file of its branch, the packed references, the
index, the settings and the local exclusions, and the table list of a repository
that stores its references in tables. Each of them is replaced when it changes, so
a HEAD that was moved and moved back between the two observations is refused,
although Git gives the same answer at both ends. A program that refreshes the
index in the same checkout at that moment makes the observation refuse as well;
it can then be repeated.

An optional `scope` joins the observation with others, as
[Maintained inventory](maintained-context.md#one-opening-and-one-closing-for-a-whole-observation)
describes. Between the opening and the closing, Git objects are read by their full
identities only.

`source_bytes_read` counts the standard-output/error bytes of both complete
Git reads, which have to be equal. It supports enclosing transaction accounting and is
excluded from semantic observation equality. This resource counter supplies
no source-authentication or snapshot authority.

This API observes Git inputs only. It does not read or classify every current
file, enrol ignored/generated roots, authenticate a task, grant source access,
prove maintained-inventory completeness, or authorise an effect. Those remain
the enclosing installed owner's responsibilities. The caller must already hold
source-access permission and the applicable snapshot/lifetime guards. No
missing input triggers an alternate repository or scan fallback.

The retained-directory execution path currently requires Linux `/proc/self/fd`.
No Windows qualification is implied by parsing a portable Git object identity.

`parse_git_baseline_entries` and `parse_git_untracked_paths` expose the same
bounded format contracts for retained original Git output. They parse bytes
without invoking Git or accessing a repository; malformed, incomplete,
duplicate or over-budget entries refuse.
