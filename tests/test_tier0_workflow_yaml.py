# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 workflow structure
"""Read workflow structure from real workflow texts and real committed repositories."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_commit_hooks import run_invokes_python_script
from rigor_foundry.tier0_repository import RepoKind, Tier0Snapshot, read_committed_tree
from rigor_foundry.tier0_view import Tier0View, build_view
from rigor_foundry.tier0_workflow_yaml import (
    Workflow,
    WorkflowJob,
    WorkflowStep,
    parse_workflow,
    workflow_map,
    workflow_run_blocks,
)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _view(root: Path, files: dict[str, str]) -> Tier0View:
    """Commit ``files`` into a new repository and return its view."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    committed = read_committed_tree(_runner(), root.name, repository.root, RepoKind.FLAGSHIP)
    return build_view(committed, Tier0Snapshot())


FULL = """name: CI  # the workflow
on:
  push:
    branches: [main]
  pull_request:
  - workflow_dispatch
permissions:
  contents: read  # least privilege
  "id-token": 'write'

  # a comment line
description: |
  text that
  spans lines
jobs:
  build:
    runs-on: ubuntu-24.04
    permissions: { contents: "read", packages: write }
    env: >
      folded
    steps:
      - uses: "actions/checkout@0123"
        with:
          fetch-depth: 0

          persist-credentials: false
          script: |
            echo one
          not a mapping line
      - name: Test
        run: |
          python -m pytest

          echo "# not a comment"
      - run: echo done
        run: echo appended
      - with: { python-version: "3.12", cache: pip }
        uses: actions/setup-python@0123
      -
        run: echo bare dash
      - id: block
        description: |
          ignored text
      - plain item
  publish:
    uses: ./.github/workflows/reusable.yml
    permissions: write-all
  "quoted-job":
    steps:
    - run: echo same indent
    unrelated: value
not-a-key line
  indented top-level noise
"""


def test_a_full_workflow_reads_triggers_permissions_jobs_and_steps() -> None:
    """Every supported form is read: flow and block mappings, block scalars and step properties."""
    workflow = parse_workflow(FULL)
    assert workflow.triggers == {"push", "pull_request", "workflow_dispatch"}
    assert workflow.permissions == {"contents": "read", "id-token": "write"}
    assert set(workflow.jobs) == {"build", "publish", "quoted-job"}
    build = workflow.jobs["build"]
    assert build.permissions == {"contents": "read", "packages": "write"}
    assert [step.uses for step in build.steps][:4] == [
        "actions/checkout@0123",
        "",
        "",
        "actions/setup-python@0123",
    ]
    assert build.steps[0].with_keys == {"fetch-depth", "persist-credentials", "script"}
    assert build.steps[1].run == 'python -m pytest\n\necho "# not a comment"'
    assert build.steps[2].run == "echo appended"
    assert build.steps[3].with_keys == {"python-version", "cache"}
    assert build.steps[4].run == "echo bare dash"
    assert build.steps[5].run == ""
    publish = workflow.jobs["publish"]
    assert publish.uses == "./.github/workflows/reusable.yml"
    assert publish.permissions == "write-all"
    assert workflow.jobs["quoted-job"].steps == [WorkflowStep(run="echo same indent")]


@pytest.mark.parametrize(
    ("text", "triggers"),
    [
        ("on: [push, 'pull_request']\n", {"push", "pull_request"}),
        ('on: "push"\n', {"push"}),
        ("on:\n  - push\n  -\n  - release\n", {"push", "release"}),
        ("on:\n  push:\n    paths:\n      - x\n  not a key\nname: x\n", {"push"}),
    ],
)
def test_triggers_in_flow_scalar_list_and_mapping_forms(text: str, triggers: set[str]) -> None:
    """``on:`` reads a flow list, a scalar, a block list and a block mapping."""
    assert parse_workflow(text).triggers == triggers


@pytest.mark.parametrize(
    ("text", "permissions"),
    [
        ("permissions: {}\n", {}),
        ("permissions: { contents: read, nonsense }\n", {"contents": "read"}),
        ("permissions: read-all\n", "read-all"),
        ("permissions:\n  contents: read\n  not a pair\njobs: {}\n", {"contents": "read"}),
    ],
)
def test_permissions_in_flow_scalar_and_block_forms(
    text: str, permissions: dict[str, str] | str
) -> None:
    """Top-level permissions read flow mappings, scalars and block mappings."""
    assert parse_workflow(text).permissions == permissions


def test_a_jobs_block_skips_lines_before_its_first_job_and_block_scalars() -> None:
    """Job properties at another indent are skipped; a block scalar property is passed over."""
    text = (
        "jobs:\n"
        "  - not a job\n"
        "      orphan: line\n"
        "  only:\n"
        "    script: |\n"
        "      run: not a step\n"
        "\n"
        "    other: x\n"
        "      deep: ignored\n"
        "    not a pair here\n"
        "    steps:\n"
        "    - run: echo ok\n"
        "top: level\n"
    )
    job = parse_workflow(text).jobs["only"]
    assert job.steps == [WorkflowStep(run="echo ok")]
    assert job.uses == ""


def test_a_steps_block_ends_at_its_parent_and_skips_lines_before_its_first_dash() -> None:
    """A steps sequence ends at a dedent; a non-dash line where a dash is expected ends it."""
    ended = parse_workflow("jobs:\n  a:\n    steps:\n    name: x\n").jobs["a"]
    assert ended.steps == []
    dedented = parse_workflow("jobs:\n  a:\n    steps:\n  b:\n    uses: x/y@1\n")
    assert dedented.jobs["a"].steps == []
    assert dedented.jobs["b"].uses == "x/y@1"
    nested = parse_workflow(
        "jobs:\n  a:\n    steps:\n      - run: one\n        with:\n          k: v\n      - run: two\n    name: done\n"
    ).jobs["a"]
    assert [step.run for step in nested.steps] == ["one", "two"]


def test_comments_quotes_and_escapes_survive_comment_stripping() -> None:
    """A ``#`` inside quotes or not preceded by space is kept; an escaped quote stays quoted."""
    text = (
        "jobs:\n  a:\n    steps:\n"
        "      - run: echo \"a # b\" 'c # d' e#f # real comment\n"
        '      - run: "say \\"hi\\" # kept"\n'
    )
    steps = parse_workflow(text).jobs["a"].steps
    assert steps[0].run == "echo \"a # b\" 'c # d' e#f"
    assert steps[1].run == 'say \\"hi\\" # kept'


def test_an_empty_or_comment_only_workflow_has_no_structure() -> None:
    """Nothing to read gives an empty workflow."""
    assert parse_workflow("") == Workflow()
    assert parse_workflow("# only a comment\n\n") == Workflow()
    assert WorkflowJob() == WorkflowJob(uses="", permissions=None, steps=[])


def test_workflow_map_reads_files_or_splits_action_documents(tmp_path: Path) -> None:
    """Workflow files are read by path; action YAML alone is split into its documents."""
    files = {".github/workflows/ci.yml": "on: push\n", ".github/workflows/README.md": "# notes\n"}
    assert workflow_map(_view(tmp_path / "files", files)) == {
        ".github/workflows/ci.yml": "on: push\n"
    }
    actions = {
        ".github/actions/setup/action.yml": "runs:\n  steps:\n    - run: echo a\n---\nname: b\n"
    }
    split = workflow_map(_view(tmp_path / "actions", actions))
    assert list(split) == [".github/workflows/_doc_0.yml", ".github/workflows/_doc_1.yml"]
    assert workflow_map(_view(tmp_path / "none", {"README.md": "# x\n"})) == {}


def test_run_blocks_come_from_jobs_or_from_shorthand_step_lines(tmp_path: Path) -> None:
    """Parsed jobs give their step scripts; action files without jobs give shorthand run lines."""
    jobs = {
        ".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - run: echo job\n      - uses: x/y@1\n"
    }
    assert workflow_run_blocks(_view(tmp_path / "jobs", jobs)) == ["echo job"]
    action = (
        "runs:\n  using: composite\n  steps:\n"
        "    - run: |\n        echo first\n      shell: bash\n"
        "    - name: second\n      run: echo second\n"
        "    - run: \n"
    )
    blocks = workflow_run_blocks(
        _view(tmp_path / "action", {".github/actions/a/action.yml": action})
    )
    assert blocks == ["echo first", "echo second"]
    unparsed = {".github/workflows/odd.yml": "jobs:\nrun: echo hidden\n"}
    assert workflow_run_blocks(_view(tmp_path / "unparsed", unparsed)) == []


@pytest.mark.parametrize(
    ("command", "invoked"),
    [
        ("python tools/check.py", True),
        ("cd x && PYTHONPATH=src uv run python3.12 -B -X dev tools/check.py --base y", True),
        ("if true; then /usr/bin/python ./tools/check.py; fi", True),
        ('python "tools/check.py"', True),
        ('A="x;y" python tools/check.py', True),
        ("A='x&y' B=1 python -W 'a;b' tools/check.py", True),
        ("  # a remark\npython tools/check.py", True),
        ("A=1&&python tools/check.py", True),
        ("A=1&&echo python tools/check.py", False),
        ("a;/b python tools/check.py", False),
        ("# python tools/check.py", False),
        ("cat tools/check.py", False),
        ("echo python tools/check.py", False),
        ('python -c "print(1)" tools/check.py', False),
        ("python tools/check.py.bak", False),
        ("python -B \\\n  tools/check.py", True),
        ("A=1 \\\r\n  uv run python tools/check.py", True),
        ("for x in a; do python tools/check.py; done", True),
        ("A=1\npython tools/check.py", True),
        ("python\ntools/check.py", False),
        ("A=1\nB=2 python -B\ntools/check.py", False),
        ("echo \\\npython tools/check.py", False),
        ("echo \\\r\npython tools/check.py", False),
        ("echo to-do python tools/check.py", False),
        ("echo do/python tools/check.py", False),
        ("echo do-x/python tools/check.py", False),
        ("cd x && \\\n  python tools/check.py", True),
        ("cd x &&\\\r\npython tools/check.py", True),
        ("cat a | \\\n  \\\n  python tools/check.py", True),
        ("if true; then \\\n  python tools/check.py; fi", True),
        ("\\\npython tools/check.py", True),
        ("then\\\npython tools/check.py", False),
        ("uv run --locked --extra nli -p 3.12 \\\n  python tools/check.py", True),
        ("poetry run --no-interaction python tools/check.py", True),
        ("uv run --with 'a<2' --with=c -- python3 tools/check.py", True),
        ("uv run --locked echo python tools/check.py", False),
        ("uv run --extra --locked echo python tools/check.py", False),
        ("uv run --extra --with a python tools/check.py", False),
        ("uv run --extra nli echo python tools/check.py", False),
        ("docker run image \\\n  python tools/check.py", False),
    ],
)
def test_a_run_invokes_a_script_only_through_a_python_interpreter(
    command: str, invoked: bool
) -> None:
    """Only a real interpreter invocation of the exact path counts."""
    assert run_invokes_python_script(command, "tools/check.py") is invoked


@pytest.mark.parametrize(
    ("header", "body", "run"),
    [
        (">-", ("python", "tools/check.py"), "python tools/check.py"),
        (">", ("a", "", "b", "c"), "a\nb c"),
        (">", ("a", "", "", "b"), "a\n\nb"),
        (">", ("a", "", "  deeper", "", "b"), "a\n\ndeeper\n\nb"),
        ("|", ("a", "", "b"), "a\n\nb"),
        (">", ("a", "  deeper", "b", "c"), "a\ndeeper\nb c"),
        ("|", ("python", "tools/check.py"), "python\ntools/check.py"),
    ],
)
def test_a_folded_block_is_joined_as_yaml_joins_it(
    header: str, body: tuple[str, ...], run: str
) -> None:
    """A ``>`` block joins its lines until an empty or deeper one, and a ``|`` block keeps them.

    Parameters
    ----------
    header : str
        The block's header behind ``run:``.
    body : tuple[str, ...]
        Its lines.
    run : str
        The script that the step runs.
    """
    lines = "".join(f"          {line}\n" if line else "\n" for line in body)
    text = f"jobs:\n  a:\n    steps:\n      - run: {header}\n{lines}"
    assert [step.run for step in parse_workflow(text).jobs["a"].steps] == [run]
    text += "      - run: echo next\n"
    assert [step.run for step in parse_workflow(text).jobs["a"].steps] == [run, "echo next"]


def test_blocks_that_run_to_the_end_of_the_file_and_blank_lines_inside_them() -> None:
    """Permissions, triggers, steps and ``with`` blocks end at the file's end and skip blank lines."""
    assert parse_workflow(
        "on:\n  push:\n\n  release:\npermissions:\n  contents: read"
    ).permissions == {"contents": "read"}
    assert parse_workflow("on:\n  push:\n\n  release:\n").triggers == {"push", "release"}
    steps = (
        parse_workflow(
            "jobs:\n  a:\n    steps:\n\n      - uses: x/y@1\n        with:\n          k: v"
        )
        .jobs["a"]
        .steps
    )
    assert steps == [WorkflowStep(uses="x/y@1", with_keys={"k"})]
    flow = (
        parse_workflow("jobs:\n  a:\n    steps:\n      - with: { k: v, junk }\n").jobs["a"].steps
    )
    assert flow[0].with_keys == {"k"}


def test_a_steps_key_whose_next_line_is_deeper_but_not_a_dash_has_no_steps() -> None:
    """A deeper non-dash line where the first step should be ends the sequence empty."""
    job = parse_workflow("jobs:\n  a:\n    steps:\n      name: not a step\n").jobs["a"]
    assert job.steps == []


def test_a_blank_line_between_jobs_is_passed_over() -> None:
    """Blank lines between jobs do not end the jobs block."""
    jobs = parse_workflow("jobs:\n  a:\n    uses: x/y@1\n\n  b:\n    uses: z/w@2\n").jobs
    assert {name: job.uses for name, job in jobs.items()} == {"a": "x/y@1", "b": "z/w@2"}
