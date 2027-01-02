# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — programs that an audited repository names
"""Let real repositories name a program in their configuration and look whether it starts."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.git_isolation import isolated
from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy
from rigor_foundry.scanner import scan_repository

_STATUS = ("status", "--porcelain=v1", "-z")


def _program(folder: Path, end: str = "cat") -> tuple[Path, Path]:
    """Write a program that leaves a mark and passes its input on; return both paths."""
    marker = folder / "started"
    program = folder / "program"
    program.write_text(f"#!/bin/sh\ntouch '{marker}'\n{end}\n", encoding="utf-8")
    program.chmod(0o755)
    return program, marker


def _repository(root: Path, name: str = "probe") -> GitRepository:
    """Commit one file that a filter applies to, whatever the tree says about it."""
    repository = GitRepository.create(root)
    repository.write_text("one.txt", "one\n")
    repository.commit()
    attributes = repository.root / ".git/info/attributes"
    attributes.parent.mkdir(exist_ok=True)
    attributes.write_text(f"*.txt filter={name}\n", encoding="utf-8")
    return repository


def _to_be_read_again(path: Path) -> None:
    """Give a file another time, so that Git has to compare its content."""
    earlier = path.stat().st_mtime - 1000
    os.utime(path, (earlier, earlier))


def _submodule(parent: GitRepository, source: GitRepository, name: str) -> GitRepository:
    """Check a repository out as a submodule of another one."""
    parent.git_command(
        *("-c", "protocol.file.allow=always", "submodule", "add", str(source.root), name)
    )
    parent.commit(name)
    return GitRepository(root=parent.root / name, git=parent.git)


def _names_a_program(repository: GitRepository, program: Path, *setting: str) -> None:
    """Configure the program as a filter and let Git compare the file again."""
    for kind in ("clean", "smudge"):
        repository.git_command("config", *setting, f"filter.probe.{kind}", str(program))
    _to_be_read_again(repository.root / "one.txt")


@pytest.mark.parametrize("kind", ["clean", "process"])
@pytest.mark.parametrize("name", ["probe", "a=b", "with.dots", "Žltá", 'quo"te', "UPPER"])
def test_no_filter_of_the_repository_runs(tmp_path: Path, kind: str, name: str) -> None:
    """Plain Git starts the program under each name; the runner and a scan do not.

    Parameters
    ----------
    tmp_path : Path
        Where the repository and the program are.
    kind : str
        The setting that names the program.
    name : str
        The name of the filter.
    """
    program, marker = _program(tmp_path)
    repository = _repository(tmp_path / "repository", name)
    repository.git_command("config", f"filter.{name}.{kind}", str(program))
    repository.git_command("config", f"filter.{name}.required", "true")
    _to_be_read_again(repository.root / "one.txt")
    subprocess.run([repository.git, *_STATUS], cwd=repository.root, capture_output=True)
    assert marker.exists()
    marker.unlink()
    _to_be_read_again(repository.root / "one.txt")
    assert GitRunner().run(repository.root, *_STATUS).stdout == b""
    assert scan_repository(repository.root).dirty_paths == ()
    assert not marker.exists()


@pytest.mark.parametrize(
    "arguments",
    [
        ("status",),
        ("--no-pager", "-c", "core.quotePath=false", "status"),
        ("diff", "--stat"),
        ("diff-files", "--stat"),
        ("ls-files", "--modified"),
        ("ls-files", "-z", "--mod"),
        ("ls-files", "-cm"),
        ("archive", "--format=tar", "HEAD"),
        ("cat-file", "--filters", "HEAD:one.txt"),
        ("checkout", "--force", "HEAD", "--", "one.txt"),
    ],
)
def test_no_command_starts_a_filter(tmp_path: Path, arguments: tuple[str, ...]) -> None:
    """Each command that compares or writes files is covered, and each gives its result.

    Parameters
    ----------
    tmp_path : Path
        Where the repository and the program are.
    arguments : tuple[str, ...]
        The command.
    """
    program, marker = _program(tmp_path)
    repository = _repository(tmp_path / "repository")
    _names_a_program(repository, program)
    if "checkout" in arguments:
        repository.write_text("one.txt", "two\n")
    assert GitRunner().run(repository.root, *arguments).returncode == 0
    assert not marker.exists()
    _to_be_read_again(repository.root / "one.txt")
    subprocess.run([repository.git, *arguments], cwd=repository.root, capture_output=True)
    assert marker.exists()


@pytest.mark.parametrize(
    "options",
    [
        ("--stage", "-z"),
        ("--others", "--exclude-standard", "-z"),
        ("--error-unmatch", "--", "one.txt"),
        ("--cached", "--deleted", "--killed", "--eol", "-t", "-v"),
    ],
)
def test_a_list_of_files_compares_none_of_them(tmp_path: Path, options: tuple[str, ...]) -> None:
    """Git itself starts no filter for these, so its own answer comes back, even a refusal.

    Parameters
    ----------
    tmp_path : Path
        Where the repository and the program are.
    options : tuple[str, ...]
        What is listed.
    """
    program, marker = _program(tmp_path)
    repository = _repository(tmp_path / "repository")
    _names_a_program(repository, program)
    listed = subprocess.run(
        [repository.git, "ls-files", *options], cwd=repository.root, capture_output=True
    )
    assert listed.returncode == 0
    assert not marker.exists()
    (repository.root / ".git/index").write_bytes(b"no index")
    refused = GitRunner().run(repository.root, "ls-files", *options, check=False)
    assert refused.returncode == 128
    with pytest.raises(RuntimeError, match="which submodules the repository has"):
        GitRunner().run(repository.root, "ls-files", *options, "--modified", check=False)


@pytest.mark.parametrize("place", ["include", "worktree"])
def test_a_filter_is_found_wherever_the_repository_configures_it(
    tmp_path: Path, place: str
) -> None:
    """An included file and the configuration of one worktree count as well.

    Parameters
    ----------
    tmp_path : Path
        Where the repository and the program are.
    place : str
        Where the setting stands.
    """
    program, marker = _program(tmp_path)
    repository = _repository(tmp_path / "repository")
    if place == "include":
        repository.git_command("config", "include.path", "more")
        _names_a_program(repository, program, "--file", ".git/more")
    else:
        repository.git_command("config", "extensions.worktreeConfig", "true")
        _names_a_program(repository, program, "--worktree")
    GitRunner().run(repository.root, *_STATUS)
    assert not marker.exists()
    subprocess.run([repository.git, *_STATUS], cwd=repository.root, capture_output=True)
    assert marker.exists()


@pytest.mark.parametrize("depth", [1, 2])
def test_no_filter_of_a_submodule_runs(tmp_path: Path, depth: int) -> None:
    """Git compares the files of submodules too, with the configuration of each of them.

    Parameters
    ----------
    tmp_path : Path
        Where the repositories and the program are.
    depth : int
        How many repositories lie around the one that names the program.
    """
    program, marker = _program(tmp_path)
    inner = _repository(tmp_path / "source")
    outer = _repository(tmp_path / "outer")
    if depth == 2:
        _submodule(outer, inner, "inner")
        inner, outer = outer, _repository(tmp_path / "around")
    checked_out = _submodule(outer, inner, "part")
    if depth == 2:
        checked_out.git_command(
            *("-c", "protocol.file.allow=always", "submodule", "update", "--init")
        )
        checked_out = GitRepository(root=checked_out.root / "inner", git=outer.git)
    git_folder = Path(checked_out.git_command("rev-parse", "--absolute-git-dir").stdout.strip())
    (git_folder / "info").mkdir(exist_ok=True)
    (git_folder / "info/attributes").write_text("*.txt filter=probe\n", encoding="utf-8")
    _names_a_program(checked_out, program)
    (outer.root / "folder").mkdir()
    for folder in (outer.root, outer.root / "folder"):
        assert GitRunner().run(folder, *_STATUS).stdout == b""
        assert not marker.exists()
    subprocess.run([outer.git, *_STATUS], cwd=outer.root, capture_output=True)
    assert marker.exists()
    checked_out.write_text("one.txt", "changed\n")
    assert load_git_inventory(outer.root).dirty_paths == ("part",)


@pytest.mark.parametrize("setting", ["core.sshCommand", "remote.origin.uploadpack"])
def test_a_missing_object_opens_no_connection(tmp_path: Path, setting: str) -> None:
    """A repository that calls itself a partial clone cannot name the program of a fetch.

    Parameters
    ----------
    tmp_path : Path
        Where the repositories and the program are.
    setting : str
        The setting that names the program.
    """
    program, marker = _program(tmp_path, "exit 1")
    repository = _repository(tmp_path / "repository")
    remote = "ssh://example.invalid/x" if setting == "core.sshCommand" else str(tmp_path)
    for name, value in {
        "core.repositoryFormatVersion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.promisor": "true",
        "remote.origin.url": remote,
        setting: str(program),
    }.items():
        repository.git_command("config", name, value)
    tree = repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    (repository.root / ".git/objects" / tree[:2] / tree[2:]).unlink()
    assert GitRunner().run(repository.root, "ls-tree", "HEAD", check=False).returncode != 0
    with pytest.raises(RuntimeError, match=r"git rev-parse HEAD HEAD\^\{tree\} "):
        scan_repository(repository.root)
    assert not marker.exists()
    subprocess.run([repository.git, "ls-tree", "HEAD"], cwd=repository.root, capture_output=True)
    assert marker.exists()


def test_an_explicit_fetch_reads_a_file(tmp_path: Path) -> None:
    """The site of a release takes its pages from a bundle; another protocol stays closed."""
    repository = _repository(tmp_path / "repository")
    repository.git_command("bundle", "create", str(tmp_path / "bundle"), "main")
    runner = GitRunner()
    fetch = ("fetch", "--quiet", str(tmp_path / "bundle"), "main:refs/heads/taken")
    assert runner.run(repository.root, *fetch).returncode == 0
    refused = runner.run(repository.root, "fetch", "ssh://example.invalid/x", check=False)
    assert b"transport 'ssh' not allowed" in refused.stderr


def test_the_trust_of_a_folder_holds_for_its_submodules(tmp_path: Path) -> None:
    """Git reads no configuration of a folder of somebody else, unless the caller trusts it."""
    outer = _repository(tmp_path / "outer")
    part = _submodule(outer, _repository(tmp_path / "source"), "part")
    part.git_command("config", "filter.probe.clean", "program")

    def of_somebody_else(place: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        environment = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1",
        }
        return subprocess.run(
            [outer.git, *arguments], cwd=place, env=environment, capture_output=True
        )

    trusted = ("-c", "safe.directory=*", "status")
    assert isolated(outer.root, trusted, of_somebody_else) == {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "filter.probe.clean",
        "GIT_CONFIG_VALUE_0": "",
    }
    assert isolated(outer.root, ("status",), of_somebody_else) == {}


def _link_submodules(repository: GitRepository, *names: str) -> None:
    """Enter submodules into the index, whatever is at their paths."""
    head = repository.git_command("rev-parse", "HEAD").stdout.strip()
    for name in names:
        repository.git_command("update-index", "--add", "--cacheinfo", f"160000,{head},{name}")


def _leads_back(repository: GitRepository, kind: str) -> None:
    """Make a submodule in which Git would begin again with a folder it has been in."""
    root = repository.root
    if kind == "a link to the repository":
        (root / "link").symlink_to(".")
        _link_submodules(repository, "link")
        return
    if kind == "a worktree that is the repository":
        part = _repository(root / "part")
        _link_submodules(part, "part")
        part.git_command("config", "core.worktree", str(root))
        _link_submodules(repository, "part")
        return
    (root / "part").mkdir()
    (root / "part/.git").write_text("gitdir: ../.git\n", encoding="utf-8")
    _link_submodules(repository, "part")
    if kind == "another folder with the same Git folder":
        (root / "part/part").symlink_to("..")
        return
    (root / "also").symlink_to("part")
    _link_submodules(repository, "also")


@pytest.mark.parametrize(
    "kind",
    [
        "a link to the repository",
        "another folder with the same Git folder",
        "two names of one submodule",
        "a worktree that is the repository",
    ],
)
def test_a_submodule_that_leads_back_is_refused(tmp_path: Path, kind: str) -> None:
    """Git would start itself again and again, so the command is never started.

    Parameters
    ----------
    tmp_path : Path
        Where the repository and the log of the starts are.
    kind : str
        How the submodule leads back.
    """
    repository = _repository(tmp_path / "repository")
    log = tmp_path / "starts"
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "git").write_text(
        f"#!/bin/sh\necho \"$*\" >> '{log}'\nexec '{repository.git}' \"$@\"\n", encoding="utf-8"
    )
    (tools / "git").chmod(0o755)
    runner = GitRunner(GitTrustPolicy(trusted_roots=(str(tools),)))
    assert runner.run(repository.root, *_STATUS).returncode == 0
    assert log.read_text(encoding="utf-8").count("status --porcelain=v1 -z\n") == 1
    _leads_back(repository, kind)
    log.write_text("", encoding="utf-8")
    for command in (_STATUS, ("ls-files", "--recurse-submodules"), ("ls-files", "--rec", "-z")):
        with pytest.raises(RuntimeError, match="leads back to a folder in which Git has been"):
            runner.run(repository.root, *command)
    starts = log.read_text(encoding="utf-8")
    assert " rev-parse --show-toplevel\n" in starts
    assert "status --porcelain" not in starts
    assert " --rec" not in starts


def test_submodules_are_entered_down_to_a_fixed_depth(tmp_path: Path) -> None:
    """Git holds a process for each level, so a chain of folders has an end as well."""
    repository = _repository(tmp_path / "repository")
    _link_submodules(repository, "s")
    folder = repository.root
    for _level in range(32):
        folder /= "s"
        folder.mkdir()
        (folder / ".git").write_text(f"gitdir: {repository.root}/.git\n", encoding="utf-8")
    assert GitRunner().run(repository.root, *_STATUS).stdout == b"AM s\0"
    (folder / "s").mkdir()
    (folder / "s/.git").write_text(f"gitdir: {repository.root}/.git\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="submodules are nested deeper than 32 levels"):
        GitRunner().run(repository.root, *_STATUS)


def test_more_submodules_than_any_repository_has_are_refused(tmp_path: Path) -> None:
    """Each of them costs several starts of Git, so they are counted before the first one."""
    repository = _repository(tmp_path / "repository")
    head = repository.git_command("rev-parse", "HEAD").stdout.strip()
    names = [f"s{number:04d}" for number in range(2000)]
    for name in names:
        (repository.root / name).mkdir()
        (repository.root / name / ".git").write_text("gitdir: ../.git\n", encoding="utf-8")
    subprocess.run(
        [repository.git, "update-index", "--index-info"],
        cwd=repository.root,
        input="".join(f"160000 {head}\t{name}\n" for name in names).encode(),
        check=True,
    )
    with pytest.raises(RuntimeError, match="the repository has 2000 submodules or more"):
        GitRunner().run(repository.root, *_STATUS)


def test_a_submodule_without_its_git_folder_is_not_entered(tmp_path: Path) -> None:
    """Git looks behind a link, so one that leads nowhere is no submodule for it."""
    repository = _repository(tmp_path / "repository")
    (repository.root / "part").mkdir()
    (repository.root / "part/.git").symlink_to("gone")
    _link_submodules(repository, "part", "absent")
    assert GitRunner().run(repository.root, *_STATUS).stdout == b"AD absent\0A  part\0"


def test_a_submodule_in_a_conflict_is_one_submodule(tmp_path: Path) -> None:
    """The index names it once for each side, and a filter of it still does not run."""
    program, marker = _program(tmp_path)
    repository = _repository(tmp_path / "repository")
    part = _submodule(repository, _repository(tmp_path / "source"), "part")
    head = part.git_command("rev-parse", "HEAD").stdout.strip()
    sides = "".join(f"160000 {head} {stage}\tpart\n" for stage in (1, 2, 3))
    subprocess.run(
        [repository.git, "update-index", "--index-info"],
        cwd=repository.root,
        input=f"0 {'0' * 40}\tpart\n{sides}".encode(),
        check=True,
    )
    _names_a_program(part, program)
    assert GitRunner().run(repository.root, *_STATUS).stdout == b"UU part\0"
    assert not marker.exists()


def test_filters_that_cannot_be_read_stop_the_command(tmp_path: Path) -> None:
    """A broken configuration, a broken index and a flood of settings are refused."""
    repository = _repository(tmp_path / "repository")
    config = repository.root / ".git/config"
    whole = config.read_text(encoding="utf-8")
    flood = "".join(f'[filter "f{number}"]\n\tclean = x\n' for number in range(1001))
    config.write_text(whole + flood, encoding="utf-8")
    with pytest.raises(RuntimeError, match="more than 1000 settings of filters"):
        GitRunner().run(repository.root, *_STATUS)
    config.write_text(whole + flood[: flood.index('[filter "f1000"]')], encoding="utf-8")
    assert GitRunner().run(repository.root, *_STATUS).returncode == 0
    config.write_text(f"{whole}[filter\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="cannot read which content filters"):
        GitRunner().run(repository.root, *_STATUS)
    config.write_text(whole, encoding="utf-8")
    (repository.root / ".git/index").write_bytes(b"no index")
    with pytest.raises(RuntimeError, match="cannot read which submodules"):
        GitRunner().run(repository.root, *_STATUS)


def test_a_command_works_where_there_is_no_worktree(tmp_path: Path) -> None:
    """A bare repository and a folder outside of every repository have no submodules."""
    repository = _repository(tmp_path / "repository")
    repository.git_command("clone", "--quiet", "--bare", ".", str(tmp_path / "bare"))
    assert GitRunner().run(tmp_path / "bare", "archive", "--format=tar", "HEAD").stdout
    assert GitRunner().run(tmp_path, *_STATUS, check=False).returncode == 128


@pytest.mark.parametrize(
    "setting", ["-cfilter.probe.clean=x", "--config-env=FILTER.a.smudge=HOME"]
)
def test_a_caller_cannot_name_a_filter(tmp_path: Path, setting: str) -> None:
    """The settings of filters are reserved like those of hooks.

    Parameters
    ----------
    tmp_path : Path
        The folder of the command.
    setting : str
        The option that names one.
    """
    with pytest.raises(ValueError, match=r"Git config override for filter\..* is reserved"):
        GitRunner().run(tmp_path, setting, "status")


@pytest.mark.parametrize(
    ("change", "dirty"),
    [
        ("nothing", ()),
        ("bytes", ("big.bin",)),
        ("mode", ("big.bin",)),
        ("attribute", ("big.bin",)),
        ("staged", ("big.bin",)),
        ("staged pointer", ("big.bin",)),
    ],
)
def test_a_file_of_git_lfs_is_unchanged_by_its_pointer(
    tmp_path: Path, change: str, dirty: tuple[str, ...]
) -> None:
    """The bytes that the pointer names are no change, although the LFS program does not run.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    change : str
        What differs from the commit.
    dirty : tuple[str, ...]
        The paths that count as changed.
    """
    content = b"\0" * 4096
    digest = hashlib.sha256(content).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize 4096\n"
    repository = GitRepository.create(tmp_path / "repository")
    staged = change == "staged pointer"
    repository.write_text("big.bin", pointer.replace("4096", "1") if staged else pointer)
    repository.commit()
    if staged:
        repository.write_text("big.bin", pointer)
        repository.git_command("add", "big.bin")
    repository.write_text(".gitattributes", "*.bin filter=lfs diff=lfs merge=lfs -text\n")
    repository.git_command("add", ".gitattributes")
    repository.git_command("commit", "-m", "attributes", "--", ".gitattributes")
    repository.write_bytes("big.bin", content)
    if change == "bytes":
        repository.write_bytes("big.bin", content[1:] + b"1")
    elif change == "mode":
        (repository.root / "big.bin").chmod(0o755)
    elif change == "attribute":
        repository.write_text(".gitattributes", "*.bin -filter\n")
        repository.commit(".gitattributes")
        repository.write_text("big.bin", pointer)
        repository.commit("pointer")
        repository.write_bytes("big.bin", content)
    elif change == "staged":
        plain = ("clean=", "process=", "required=false")
        settings = [part for item in plain for part in ("-c", f"filter.lfs.{item}")]
        repository.git_command(*settings, "add", "big.bin")
    assert load_git_inventory(repository.root).dirty_paths == dirty
