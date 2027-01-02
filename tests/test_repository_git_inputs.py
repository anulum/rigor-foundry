# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — actual Git repository input tests
"""Exercise baseline, staged, unmerged and nonignored inputs from real Git roots."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import cast

import pytest
from invalid_arguments import invalid_arguments
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy
from rigor_foundry.observation_scope import observation_scope
from rigor_foundry.policy_read_budget import PolicyReadBudget1
from rigor_foundry.repository_git_inputs import (
    observe_repository_git_inputs,
    parse_git_baseline_entries,
    parse_git_untracked_paths,
)


def _budget(
    *, document: int = 65536, total: int = 1048576, references: int = 256
) -> PolicyReadBudget1:
    """Supply explicit bounds for the actual repository plumbing transaction."""
    return PolicyReadBudget1.build(
        max_document_bytes=document,
        max_source_bytes=65536,
        max_total_source_bytes=total,
        max_sources=16,
        max_rules=16,
        max_references=references,
        max_depth=8,
    )


@pytest.mark.parametrize("object_format", ("sha1", "sha256"))
def test_repository_inputs_keep_baseline_staged_unstaged_and_untracked_paths(
    tmp_path: Path, object_format: str
) -> None:
    """Deleted and renamed baseline entries remain alongside current and untracked paths."""
    repository = GitRepository.create(tmp_path / "repository", object_format=object_format)
    repository.write_text("src/before.py", "VALUE = 1\n")
    repository.write_text("src/modified.py", "VALUE = 2\n")
    baseline = repository.commit()
    repository.git_command("mv", "src/before.py", "src/after.py")
    repository.write_text("src/modified.py", "VALUE = 3\n")
    repository.write_text("src/new.py", "VALUE = 4\n")
    repository.write_text("docs/internal/retained.md", "private ignored material\n")
    runner = GitRunner()
    observed = observe_repository_git_inputs(
        repository.root, baseline_head=baseline, runner=runner, budget=_budget()
    )
    assert observed.baseline_head == observed.head == baseline
    assert observed.head_tree == observed.baseline_tree
    assert observed.object_format == object_format
    assert {entry.relative_path for entry in observed.baseline_entries.entries} == {
        ".gitignore",
        "src/before.py",
        "src/modified.py",
    }
    assert {entry.relative_path for entry in observed.index.entries} == {
        ".gitignore",
        "src/after.py",
        "src/modified.py",
    }
    assert observed.untracked_paths == ("src/new.py",)
    assert b"src/before.py\0" in observed.status_bytes
    assert b"src/after.py\0" in observed.status_bytes
    assert b"src/modified.py\0" in observed.status_bytes
    assert observed.index.unmerged_paths == ()
    assert observed.git_provenance == runner.provenance
    assert repository.git_command("rev-parse", "HEAD").stdout.strip() == baseline


@pytest.mark.parametrize("object_format", ("sha1", "sha256"))
def test_repository_inputs_distinguish_earlier_baseline_head_index_and_worktree(
    tmp_path: Path, object_format: str
) -> None:
    """A later commit and two uncommitted versions retain their distinct identities."""
    repository = GitRepository.create(tmp_path / "repository", object_format=object_format)
    repository.write_text("source.py", "VALUE = 1\n")
    baseline = repository.commit()
    baseline_blob = repository.git_command("rev-parse", "HEAD:source.py").stdout.strip()
    repository.write_text("source.py", "VALUE = 2\n")
    head = repository.commit()
    head_blob = repository.git_command("rev-parse", "HEAD:source.py").stdout.strip()
    repository.write_text("source.py", "VALUE = 3\n")
    repository.git_command("add", "source.py")
    staged_blob = repository.git_command("rev-parse", ":source.py").stdout.strip()
    repository.write_text("source.py", "VALUE = 4\n")
    repository.write_text("src/nový.py", "VALUE = 5\n")

    observed = observe_repository_git_inputs(
        repository.root, baseline_head=baseline, runner=GitRunner(), budget=_budget()
    )

    assert observed.baseline_head == baseline
    assert observed.head == head != baseline
    assert (
        observed.baseline_tree
        == repository.git_command("rev-parse", baseline + "^{tree}").stdout.strip()
    )
    assert observed.head_tree == repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    assert observed.baseline_tree != observed.head_tree
    before = next(
        entry for entry in observed.baseline_entries.entries if entry.relative_path == "source.py"
    )
    staged = next(entry for entry in observed.index.entries if entry.relative_path == "source.py")
    assert before.object_id == baseline_blob
    assert staged.object_id == staged_blob
    assert len({baseline_blob, head_blob, staged_blob}) == 3
    assert observed.untracked_paths == ("src/nový.py",)
    assert b"MM source.py\0" in observed.status_bytes
    assert "?? src/nový.py\0".encode() in observed.status_bytes
    assert (repository.root / "source.py").read_text(encoding="utf-8") == "VALUE = 4\n"
    assert repository.git_command("rev-parse", "HEAD").stdout.strip() == head
    assert repository.git_command("rev-parse", ":source.py").stdout.strip() == staged_blob


def test_repository_inputs_retain_all_real_unmerged_index_stages(tmp_path: Path) -> None:
    """Actual stages one, two and three survive observation instead of being discarded."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("conflict.txt", "baseline\n")
    baseline = repository.commit()
    blob = repository.git_command("rev-parse", "HEAD:conflict.txt").stdout.strip()
    rows = f"0 {'0' * 40}\tconflict.txt\n" + "".join(
        f"100644 {blob} {stage}\tconflict.txt\n" for stage in (1, 2, 3)
    )
    subprocess.run(
        [repository.git, "update-index", "--index-info"],
        cwd=repository.root,
        input=rows.encode(),
        check=True,
        capture_output=True,
    )
    observed = observe_repository_git_inputs(
        repository.root, baseline_head=baseline, runner=GitRunner(), budget=_budget()
    )
    entries = tuple(
        entry for entry in observed.index.entries if entry.relative_path == "conflict.txt"
    )
    assert tuple(entry.stage for entry in entries) == (1, 2, 3)
    assert observed.index.unmerged_paths == ("conflict.txt",)


def test_repository_inputs_keep_actual_symlink_and_gitlink_modes(tmp_path: Path) -> None:
    """Baseline and index modes retain links without traversing their targets."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("target.txt", "source\n")
    repository.symlink("source-link", "target.txt")
    parent = repository.commit()
    repository.git_command("update-index", "--add", "--cacheinfo", f"160000,{parent},dependency")
    repository.git_command("commit", "-m", "test: retain Git dependency entry")
    baseline = repository.git_command("rev-parse", "HEAD").stdout.strip()
    observed = observe_repository_git_inputs(
        repository.root, baseline_head=baseline, runner=GitRunner(), budget=_budget()
    )
    modes = {entry.relative_path: entry.mode for entry in observed.baseline_entries.entries}
    assert modes["source-link"] == "120000"
    assert modes["dependency"] == "160000"


def test_repository_inputs_refuse_subdirectory_and_symlink_roots(tmp_path: Path) -> None:
    """A containing repository or alias cannot silently replace the selected exact root."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/source.py", "VALUE = 1\n")
    baseline = repository.commit()
    with pytest.raises(ValueError, match="actual Git worktree root"):
        observe_repository_git_inputs(
            repository.root / "src", baseline_head=baseline, runner=GitRunner(), budget=_budget()
        )
    alias = tmp_path / "alias"
    alias.symlink_to(repository.root, target_is_directory=True)
    with pytest.raises(OSError):
        observe_repository_git_inputs(
            alias, baseline_head=baseline, runner=GitRunner(), budget=_budget()
        )


def test_repository_inputs_refuse_missing_baseline_and_unborn_head(tmp_path: Path) -> None:
    """A missing commit never becomes an empty baseline or an invented HEAD."""
    repository = GitRepository.create(tmp_path / "repository")
    with pytest.raises(RuntimeError, match="exit status"):
        observe_repository_git_inputs(
            repository.root, baseline_head="1" * 40, runner=GitRunner(), budget=_budget()
        )


def test_repository_inputs_refuse_a_head_that_is_no_commit(tmp_path: Path) -> None:
    """A detached HEAD with the identity of a tree gives no commit, and no empty answer."""
    repository = GitRepository.create(tmp_path / "repository")
    baseline = repository.commit()
    tree = repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    (repository.root / ".git" / "HEAD").write_text(f"{tree}\n", encoding="ascii")
    with pytest.raises(RuntimeError, match="exit status"):
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=GitRunner(), budget=_budget()
        )


def test_repository_inputs_enforce_actual_output_and_total_budgets(tmp_path: Path) -> None:
    """Actual plumbing output is refused under insufficient document or transaction bounds."""
    repository = GitRepository.create(tmp_path / "repository")
    baseline = repository.commit()
    runner = GitRunner()
    with pytest.raises(RuntimeError, match="exceeded output limit"):
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=runner, budget=_budget(document=1)
        )
    with pytest.raises(ValueError, match="total byte budget"):
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=runner, budget=_budget(total=1)
        )


def test_repository_inputs_refuse_reference_exhaustion_without_dropping_paths(
    tmp_path: Path,
) -> None:
    """A complete baseline exceeding its row allowance is refused instead of filtered."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/source.py", "VALUE = 1\n")
    baseline = repository.commit()
    with pytest.raises(ValueError, match="reference budget"):
        observe_repository_git_inputs(
            repository.root,
            baseline_head=baseline,
            runner=GitRunner(),
            budget=_budget(references=1),
        )


def test_repository_inputs_refuse_non_utf8_untracked_paths(tmp_path: Path) -> None:
    """Actual nonportable path bytes cannot silently disappear from the observed scope."""
    repository = GitRepository.create(tmp_path / "repository")
    baseline = repository.commit()
    name = os.fsencode(repository.root) + b"/untracked-\xff"
    descriptor = os.open(name, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    os.close(descriptor)
    with pytest.raises(UnicodeDecodeError):
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=GitRunner(), budget=_budget()
        )


def test_repository_inputs_close_root_descriptor_after_failed_observations(tmp_path: Path) -> None:
    """Repeated real missing-baseline failures release each retained directory handle."""
    repository = GitRepository.create(tmp_path / "repository")
    runner = GitRunner()
    before = {item.name for item in Path("/proc/self/fd").iterdir()}
    for _ in range(3):
        with pytest.raises(RuntimeError, match="exit status"):
            observe_repository_git_inputs(
                repository.root, baseline_head="1" * 40, runner=runner, budget=_budget()
            )
    after = {item.name for item in Path("/proc/self/fd").iterdir()}
    assert after == before


def test_baseline_format_parser_consumes_actual_git_output_and_refuses_corruption(
    pytestconfig: pytest.Config,
    tmp_path: Path,
) -> None:
    """Retained baseline-format bytes are checked independently of process invocation."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("source.py", "VALUE = 1\n")
    baseline = repository.commit()
    payload = repository.git_command(
        "ls-tree", "-r", "-z", "--full-tree", baseline
    ).stdout.encode()
    result = parse_git_baseline_entries(payload, budget=_budget())
    assert tuple(entry.relative_path for entry in result.entries) == (".gitignore", "source.py")
    assert parse_git_baseline_entries(b"", budget=_budget()).entries == ()
    for malformed in (
        payload[:-1],
        payload.replace(b"\t", b" "),
        payload.replace(b" blob ", b" tree "),
        payload + payload,
    ):
        with pytest.raises(ValueError):
            parse_git_baseline_entries(malformed, budget=_budget())
    with pytest.raises(ValueError, match="document budget"):
        parse_git_baseline_entries(payload, budget=_budget(document=1))
    with pytest.raises(ValueError, match="reference budget"):
        parse_git_baseline_entries(payload, budget=_budget(references=1))
    with (
        pytest.raises(ValueError, match="policy read budget"),
        invalid_arguments(pytestconfig, "repository_git_inputs", "budget"),
    ):
        parse_git_baseline_entries(payload, budget=cast(PolicyReadBudget1, None))


def test_untracked_format_parser_consumes_actual_git_output_and_refuses_corruption(
    pytestconfig: pytest.Config,
    tmp_path: Path,
) -> None:
    """No retained untracked-format row is truncated, deduplicated or omitted silently."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.commit()
    repository.write_text("new.py", "VALUE = 1\n")
    repository.write_text("second.py", "VALUE = 2\n")
    payload = repository.git_command(
        "ls-files", "--others", "--exclude-standard", "-z"
    ).stdout.encode()
    assert parse_git_untracked_paths(payload, budget=_budget()) == ("new.py", "second.py")
    assert parse_git_untracked_paths(b"", budget=_budget()) == ()
    for malformed in (payload[:-1], payload + payload):
        with pytest.raises(ValueError):
            parse_git_untracked_paths(malformed, budget=_budget())
    with pytest.raises(ValueError, match="document budget"):
        parse_git_untracked_paths(payload, budget=_budget(document=1))
    with pytest.raises(ValueError, match="reference budget"):
        parse_git_untracked_paths(payload, budget=_budget(references=1))
    with (
        pytest.raises(ValueError, match="policy read budget"),
        invalid_arguments(pytestconfig, "repository_git_inputs", "budget"),
    ):
        parse_git_untracked_paths(payload, budget=cast(PolicyReadBudget1, None))


def test_repository_inputs_refuse_relative_roots_and_noncommit_baselines(
    pytestconfig: pytest.Config, tmp_path: Path
) -> None:
    """A relative root, a tag and a tree cannot substitute for exact inputs."""
    repository = GitRepository.create(tmp_path / "repository")
    baseline = repository.commit()
    runner = GitRunner()
    with pytest.raises(ValueError, match="absolute path"):
        observe_repository_git_inputs(
            Path("."), baseline_head=baseline, runner=runner, budget=_budget()
        )
    repository.git_command("tag", "-a", "fixture-baseline", "-m", "fixture baseline")
    tag = repository.git_command("rev-parse", "refs/tags/fixture-baseline").stdout.strip()
    with pytest.raises(ValueError, match="exact commit object"):
        observe_repository_git_inputs(
            repository.root, baseline_head=tag, runner=runner, budget=_budget()
        )
    tree = repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    with pytest.raises(RuntimeError, match="exit status"):
        observe_repository_git_inputs(
            repository.root, baseline_head=tree, runner=runner, budget=_budget()
        )
    with (
        pytest.raises(ValueError, match="actual Git runner"),
        invalid_arguments(pytestconfig, "repository_git_inputs", "runner"),
    ):
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=cast(GitRunner, None), budget=_budget()
        )


@pytest.mark.parametrize("change", ("untracked", "head-and-back", "root-object", "object-format"))
def test_repository_inputs_refuse_actual_changes_at_git_process_boundaries(
    tmp_path: Path, change: str
) -> None:
    """A fixture executable delegates real Git and changes owned state at read boundaries.

    This controls actual source observations and directory objects, rather than
    replacing Python helpers. The fixture executable is not host admission proof.
    """
    repository = GitRepository.create(tmp_path / "repository")
    baseline = repository.commit()
    tools = tmp_path / "tools"
    tools.mkdir()
    executable = tools / "git"
    marker = tmp_path / "first-status"
    retained = tmp_path / "retained-repository"
    if change == "untracked":
        mutation = "printf changed > " + shlex.quote(str(repository.root / "new.py")) + "\n"
    elif change == "head-and-back":
        repository.git_command("branch", "other")
        head = "/usr/bin/git -C " + shlex.quote(str(repository.root)) + " symbolic-ref HEAD "
        mutation = f"{head}refs/heads/other\n{head}refs/heads/main\n"
    else:
        mutation = (
            "if [ -e " + shlex.quote(str(marker)) + " ]; then\n"
            "  /usr/bin/mv "
            + shlex.quote(str(repository.root))
            + " "
            + shlex.quote(str(retained))
            + "\n"
            "  /usr/bin/mkdir " + shlex.quote(str(repository.root)) + "\n"
            "else\n  printf seen > " + shlex.quote(str(marker)) + "\nfi\n"
        )
    preamble = (
        'case " $* " in *" --show-object-format "*)\n'
        "  /usr/bin/git \"$@\" | /usr/bin/sed 's/^sha1$/sha512/'; exit 0;; esac\n"
        if change == "object-format"
        else ""
    )
    executable.write_text(
        "#!/bin/sh\n"
        + preamble
        + '/usr/bin/git "$@"\nresult=$?\n'
        + 'case " $* " in *" status "*)\n'
        + mutation
        + ';; esac\nexit "$result"\n',
        encoding="utf-8",
    )
    executable.chmod(0o755)
    runner = GitRunner(GitTrustPolicy(trusted_roots=(str(tools),)))
    expected = {
        "untracked": "observations changed",
        "head-and-back": "observations changed",
        "root-object": "directory object changed",
        "object-format": "inconsistent formats",
    }
    with pytest.raises(ValueError, match=expected[change]):
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=runner, budget=_budget()
        )
    if change == "root-object":
        assert (retained / ".git/HEAD").is_file()


PLACES = (
    "HEAD",
    "branch",
    "index",
    "packed-refs",
    "config",
    "info/exclude",
    "reftable/tables.list",
)
"""The places from which Git answers a question by name."""


def _move_and_return(repository: GitRepository, place: str, commit: str) -> None:
    """Change one place as Git or an editor does, and bring the former state back."""
    command = repository.git_command
    if place == "HEAD":
        command("symbolic-ref", "HEAD", "refs/heads/other")
        command("symbolic-ref", "HEAD", "refs/heads/main")
    elif place == "branch":
        command("update-ref", "refs/heads/main", f"{commit}~1")
        command("update-ref", "refs/heads/main", commit)
    elif place == "index":
        command("rm", "--cached", "--quiet", "source")
        command("add", "source")
    else:
        file = repository.root / ".git" / place
        before = file.read_bytes()
        file.write_bytes(before + b"# moved\n")
        file.write_bytes(before)


@pytest.mark.parametrize("linked", (False, True), ids=("checkout", "worktree"))
@pytest.mark.parametrize("place", PLACES)
def test_a_place_of_git_that_moved_and_came_back_is_refused(
    tmp_path: Path, place: str, linked: bool
) -> None:
    """Git answers the same at both ends, and still the observation does not hold."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.commit()
    repository.write_text("source", "text\n")
    commit = repository.commit()
    repository.git_command("branch", "other")
    repository.git_command("pack-refs", "--all")
    repository.git_command("update-ref", "refs/heads/main", commit)
    for name in ("info/exclude", "reftable/tables.list"):
        file = repository.root / ".git" / name
        file.parent.mkdir(exist_ok=True)
        file.write_text("", encoding="utf-8")
    watched = repository
    if linked:
        repository.git_command("checkout", "--quiet", "--detach")
        repository.git_command("worktree", "add", "--quiet", str(tmp_path / "linked"), "main")
        watched = GitRepository(tmp_path / "linked", repository.git)
    runner = GitRunner()

    def observe(move: bool) -> None:
        """Observe the repository twice within one scope, with or without a move."""
        with observation_scope() as scope:
            first = observe_repository_git_inputs(
                watched.root, baseline_head=commit, runner=runner, budget=_budget(), scope=scope
            )
            if move and linked and place in {"HEAD", "branch", "index"}:
                _move_and_return(watched, place, commit)
            elif move:
                _move_and_return(repository, place, commit)
            second = observe_repository_git_inputs(
                watched.root, baseline_head=commit, runner=runner, budget=_budget(), scope=scope
            )
            assert first == second

    observe(move=False)
    with pytest.raises(ValueError, match="observations changed during capture"):
        observe(move=True)
    now = observe_repository_git_inputs(
        watched.root, baseline_head=commit, runner=runner, budget=_budget()
    )
    assert (now.head, now.status_bytes) == (commit, b"")


def test_the_limit_holds_for_the_reads_at_both_ends(tmp_path: Path) -> None:
    """A limit that only the opening read keeps refuses before the closing."""
    repository = GitRepository.create(tmp_path / "repository")
    baseline = repository.commit()
    runner = GitRunner()
    observed = observe_repository_git_inputs(
        repository.root, baseline_head=baseline, runner=runner, budget=_budget()
    )
    exact = _budget(total=observed.source_bytes_read)
    assert (
        observe_repository_git_inputs(
            repository.root, baseline_head=baseline, runner=runner, budget=exact
        )
        == observed
    )
    with pytest.raises(ValueError, match="total byte budget"):
        observe_repository_git_inputs(
            repository.root,
            baseline_head=baseline,
            runner=runner,
            budget=_budget(total=observed.source_bytes_read - 1),
        )


def test_a_line_break_in_the_path_of_a_repository_is_no_separator(tmp_path: Path) -> None:
    """Git prints both folders line by line, and only an ambiguous answer refuses."""
    repository = GitRepository.create(tmp_path / "two\nlines")
    baseline = repository.commit()
    linked = tmp_path / "linked"
    repository.git_command("worktree", "add", "--quiet", "--detach", str(linked), baseline)
    runner = GitRunner()
    for root in (repository.root, linked):
        observed = observe_repository_git_inputs(
            root, baseline_head=baseline, runner=runner, budget=_budget()
        )
        assert observed.head == baseline
    common = tmp_path / "another\nplace"
    shutil.copytree(repository.root / ".git", common)
    own = Path((linked / ".git").read_text(encoding="utf-8").removeprefix("gitdir: ").strip("\n"))
    (own / "commondir").write_text(f"{common}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot be told apart"):
        observe_repository_git_inputs(
            linked, baseline_head=baseline, runner=runner, budget=_budget()
        )


def _bytes_read() -> int:
    """Return how many bytes this process has read from files and pipes."""
    return int(Path("/proc/self/io").read_text(encoding="ascii").split()[1])


def _own_git(folder: Path) -> tuple[Path, GitRunner]:
    """Copy the real Git into a folder of its own and trust only that one."""
    folder.mkdir()
    program = Path(shutil.copy2("/usr/bin/git", folder / "git"))
    return program, GitRunner(GitTrustPolicy(trusted_roots=(str(folder),)))


def test_the_git_program_is_proven_once_at_each_end_of_an_observation(tmp_path: Path) -> None:
    """Two repositories in one scope need no more proofs of the program than one alone."""
    program, runner = _own_git(tmp_path / "tools")
    size = program.stat().st_size
    heads = {}
    for name in ("first", "second"):
        repository = GitRepository.create(tmp_path / name)
        repository.write_text("notes.txt", "text\n")
        heads[repository.root] = repository.commit()
    before = _bytes_read()
    with observation_scope() as scope:
        for root, head in heads.items():
            observe_repository_git_inputs(
                root, baseline_head=head, runner=runner, budget=_budget(), scope=scope
            )
    assert 2 * size < _bytes_read() - before < 3 * size


def test_a_git_program_that_changed_after_the_last_command_is_refused(tmp_path: Path) -> None:
    """The closing read has ended by then, and still no result leaves the scope."""
    program, runner = _own_git(tmp_path / "tools")
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("notes.txt", "text\n")
    head = repository.commit()

    def touched() -> None:
        """Change the program when the closing repeats this read, which comes last."""
        if reads:
            program.touch()
        reads.append("read")

    reads: list[str] = []
    with (
        pytest.raises(RuntimeError, match="trusted Git executable"),
        observation_scope() as scope,
    ):
        scope.read(("first read, so the last one again",), touched, refusal="never compared")
        observe_repository_git_inputs(
            repository.root, baseline_head=head, runner=runner, budget=_budget(), scope=scope
        )
    assert reads == ["read", "read"]
