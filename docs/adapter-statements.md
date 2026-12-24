<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — the digests that lock a gate tool
-->

# Locking the gate tools

A control names the tools that must have run, for example `rigor-gate`. A profile lock
names each of these tools by an adapter lock: four digests that say what the tool was.
This page defines the digests, so that two programs compute the same ones.

A tool states what it was. The release host does not take its word: it measures the
same run again and writes the locks only when nothing differs.

```sh
rigor adapter-statement --runs runs.json --adapter rigor-gate \
  --revision COMMIT --out rigor.json
rigor adapter-locks --runs runs.json \
  --statement rigor.json --statement ordinantia.json --out adapter-locks.json
```

The locks go into `rigor profile-lock --adapter-locks` and into the final
`rigor standards-audit --adapter-locks`. The [release export](addendum-g.md) refuses a
profile lock that names other tools than the audit read.

## The runs

`runs.json` names the final run of each tool on this host, the one that gets
`--adapter-locks`:

```json
{
  "schema_version": "rigor.standards.tool-runs.v1",
  "runs": [
    {
      "adapter_id": "ordinantia-scanner",
      "environment": "/opt/ordinantia",
      "argv": ["ordinantia", "scan-evidence", "--root", "/checkout", "--json"]
    }
  ]
}
```

The digest of the locks is not known before they exist. Any text can stand behind
`--adapter-locks-sha256`, because a statement writes `{digest}` for it.

`environment` is the virtual environment the tool is installed in. Known tools are
`rigor-gate` (`rigor standards-audit`) and `ordinantia-scanner`
(`ordinantia scan-evidence`).

## The statement

A statement (`rigor.standards.adapter-statement.v1`) has the members `schema_version`,
`adapter_id`, `version`, `domains`, `executable`, `config`, `command`, `environment` and
`made_by`. It holds the four things and not their digests, so a difference can be named.
Every value is a text, a list or an object. Lists are sorted by Unicode code point as
told below, and name nothing twice. An unsorted list is refused.

`version` is a semantic version, or a Python version in its normal form, such as `26.0` or
`0.2.0.dev1`. Another spelling of the same Python version is refused, because it would give
another digest.

Each of the four digests is the SHA-256, in lower-case hexadecimal, of the member's
RFC 8785 form in UTF-8. For these members that is the same as Python's
`json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

### executable

`{"kind", "name", "version", "files": [{"path", "sha256"}]}` describes the installed
distribution. `kind` is `python-distribution`; other kinds are refused today.

- `name` is in lower case, with one `-` for each run of `-`, `_` and `.`.
- The files are those of the distribution's `RECORD`, by the path that stands there, each
  hashed from the disk and held against the hash of the `RECORD`.
- Left out is what an installer writes itself: everything in `__pycache__`, everything in
  the `.dist-info` folder except `METADATA`, `WHEEL` and `entry_points.txt`, and the start
  scripts in the environment's `bin` that `entry_points.txt` names.
- Files that a wheel puts beside the installation folder stay in the list, for example
  `../../../share/tool/rules.txt`.

### config

`{"files": [{"role", "sha256"}]}` names the content of each file that holds a rule: what
decides the result, whatever is judged. `role` is the option without its dashes. Sorted
by role, then digest. A tool with all its rules in its own package has an empty list.

### command

`{"argv": [...]}` says how the tool was called: the start script without its folder, the
subcommand, then each option that was given with its value, sorted by option, then value.
Equal pairs stand once. Every option has a role:

| Role | Written as | Options of the audit, for example |
| --- | --- | --- |
| rule | `{path}`, and its content in `config` | registry, pack, profile, trust-store, evidence-map |
| file | `{path}` | repository, snapshot, adapter-locks, out |
| digest | `{digest}` | registry-sha256, release-scope-sha256 |
| revision | `{revision}` | revision |
| value | as given | name, kind, git-executable |
| flag | the option alone | dry-run |

An option without a role is refused, and so is a shortened one. The content of the
adapter locks is in no statement, because the locks follow from the statements. The name
of the repository stays, so a lock belongs to one repository.

### environment

`{"kind", "implementation", "python", "platform", "distributions", "programs", "unlisted"}`
describes what else could change the result.

- `implementation`, `python` and `platform` are `sys.implementation.name`,
  `platform.python_version()` and `sysconfig.get_platform()` of the interpreter.
- `distributions` holds `{"name", "version", "sha256"}` of every installed distribution,
  the tool too. The digest is that of its description by the rules of `executable`. Sorted
  by name.
- `programs` holds `{"name", "sha256"}` of the programs that the tool starts: `git`, and
  `ssh-keygen` for an audit with allowed signers. Sorted by name.
- `unlisted` holds `{"path", "sha256"}` of every file of the installation folder that no
  `RECORD` names, outside `__pycache__`. A path file (`.pth`) there runs at every start.
  Sorted by path.

### made_by

`{"tool", "version", "revision", "made_at"}` names the distribution, its version, the
commit it was built from and the UTC instant (`2026-12-23T11:00:00Z`). It is in no digest.
The check takes `revision` as stated: nothing in a wheel proves it.

## What is refused

An environment is refused when its files do not say what runs: an editable installation,
a file that is missing, changed, unreadable or a link, a distribution without a `RECORD`,
installed twice or with a file outside the environment, a path file that adds a folder
outside the environment, an environment that includes the system's packages, and more than
one installation folder. A command whose start script has a folder needs the `bin` folder
of the named environment. Windows environments are not supported.

`rigor adapter-locks` ends with 0 when the locks are written. It ends with 1 when a
statement is missing, has no run or differs, and lists every difference. It ends with 2
when an input is refused.

## What this does not prove

- The interpreter and its standard library are named by version, not by content. Programs
  are named by their own file; libraries and helpers that they load are not.
- A path file can hold an `import` line, which runs at every start. Its text is in the
  digests, but not what it loads from elsewhere.
- Start scripts and cached byte code are not read. Install into a new environment, and
  start tools with Python's isolated mode (`python -I`), which ignores `PYTHONPATH` and
  the user's own packages.
- RIGOR measures itself. Install it on the release host from its published wheel by hash.
- A host that is taken over can state anything. Signatures are a separate matter.

## The shared example

[example.json](https://github.com/anulum/rigor-foundry/blob/main/tests/fixtures/adapter-statement-1/example.json)
holds a statement, its four digests, its lock and cases that every reader has to refuse.
