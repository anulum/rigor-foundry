# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of many blobs with few starts of Git
"""Read real blobs in groups, and refuse what Git must not answer."""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_blobs import MAX_GROUP_BYTES, git_blob_identity, read_git_blobs
from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy
from rigor_foundry.trusted_executable import CommandOutputLimit


def _free(size: int) -> None:
    """Accept every length."""
    assert size >= 0


def _read(
    repository: GitRepository,
    names: list[str],
    *,
    runner: GitRunner | None = None,
    object_format: str = "sha1",
    maximum: int = MAX_GROUP_BYTES,
) -> list[tuple[str, bytes]]:
    """Read blobs of a repository without a limit on their sum."""
    return list(
        read_git_blobs(
            runner or GitRunner(),
            repository.root,
            repository.root,
            names,
            object_format=object_format,
            maximum_blob=maximum,
            charge=_free,
        )
    )


def _delegate(folder: Path, body: str) -> GitRunner:
    """Put a program before the real Git, which changes the answer of ``cat-file``."""
    folder.mkdir()
    program = folder / "git"
    program.write_text(
        "#!/bin/sh\ncase \" $* \" in *' cat-file '*)\n"
        + body
        + '\nesac\nexec /usr/bin/git "$@"\n',
        encoding="utf-8",
    )
    program.chmod(0o755)
    return GitRunner(GitTrustPolicy(trusted_roots=(str(folder),)))


@pytest.mark.parametrize("object_format", ("sha1", "sha256"))
def test_each_blob_comes_once_in_the_order_of_its_first_name(
    tmp_path: Path, object_format: str
) -> None:
    """Empty, binary and equal contents keep their own bytes."""
    repository = GitRepository.create(tmp_path / "repository", object_format=object_format)
    contents = [b"", b"blob 3\nabc\n", bytes(range(256)) * 300, b"\0\n\0"]
    names = []
    for number, content in enumerate(contents):
        file = repository.write_bytes(f"file{number}", content)
        names.append(repository.git_command("hash-object", "-w", str(file)).stdout.strip())
    asked = [names[2], names[0], names[2], names[1], names[3], names[0]]
    assert _read(repository, asked, object_format=object_format) == [
        (names[number], contents[number]) for number in (2, 0, 1, 3)
    ]
    for name, content in zip(names, contents, strict=True):
        assert git_blob_identity(content, object_format) == name


def test_large_blobs_are_read_in_groups_and_none_starts_nothing(tmp_path: Path) -> None:
    """A group is filled to the last byte; the real starts of Git are counted before it."""
    assert MAX_GROUP_BYTES == 8_388_608
    repository = GitRepository.create(tmp_path / "repository")
    half = MAX_GROUP_BYTES // 2
    contents = [letter * half for letter in (b"a", b"b", b"c", b"d")]
    contents += [b"e" * (MAX_GROUP_BYTES + 1), b"f"]
    names = []
    for number, content in enumerate(contents):
        file = repository.write_bytes(f"file{number}", content)
        names.append(repository.git_command("hash-object", "-w", str(file)).stdout.strip())
    log = tmp_path / "starts"
    log.touch()
    runner = _delegate(tmp_path / "tools", f'echo "$*" >> {shlex.quote(str(log))};;')
    read = _read(repository, names, runner=runner, maximum=MAX_GROUP_BYTES + 1)
    assert read == list(zip(names, contents, strict=True))
    options = [line.rpartition(" ")[2] for line in log.read_text(encoding="utf-8").splitlines()]
    assert options == ["--batch-check", "--batch", "--batch", "--batch", "--batch"]
    log.write_text("", encoding="utf-8")
    assert _read(repository, [], runner=runner) == []
    assert log.read_text(encoding="utf-8") == ""


def test_a_blob_that_is_too_large_can_be_left_out(tmp_path: Path) -> None:
    """The others are read; when none is left Git is not asked for an empty group."""
    repository = GitRepository.create(tmp_path / "repository")
    names = []
    for number, content in enumerate((b"12345", b"123", b"123456")):
        file = repository.write_bytes(f"file{number}", content)
        names.append(repository.git_command("hash-object", "-w", str(file)).stdout.strip())

    def read(maximum: int) -> list[bytes]:
        """Read what is not larger."""
        found = read_git_blobs(
            GitRunner(),
            repository.root,
            repository.root,
            names,
            object_format="sha1",
            maximum_blob=maximum,
            charge=_free,
            leave_larger=True,
        )
        return [payload for _name, payload in found]

    assert read(5) == [b"12345", b"123"]
    assert read(2) == []


def test_an_object_that_is_no_blob_or_too_large_is_refused(tmp_path: Path) -> None:
    """Nothing is read before every size is known."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_bytes("file", b"12345")
    commit = repository.commit()
    blob = repository.git_command("rev-parse", "HEAD:file").stdout.strip()
    tree = repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    for name in (commit, tree, "0" * 40):
        with pytest.raises(ValueError, match=f"Git has no blob {name}"):
            _read(repository, [blob, name])
    assert _read(repository, [blob], maximum=5) == [(blob, b"12345")]
    with pytest.raises(ValueError, match="byte budget of one source"):
        _read(repository, [blob], maximum=4)


def test_the_exact_length_is_charged_before_a_group_is_read(tmp_path: Path) -> None:
    """A refusal of the charge comes before the bytes."""
    repository = GitRepository.create(tmp_path / "repository")
    file = repository.write_bytes("file", b"12345")
    blob = repository.git_command("hash-object", "-w", str(file)).stdout.strip()
    line = len(f"{blob} blob 5\n")
    charged: list[int] = []

    def charge(size: int) -> None:
        """Allow the description and refuse the bytes."""
        charged.append(size)
        if len(charged) == 2:
            raise LookupError("too many")

    with pytest.raises(LookupError, match="too many"):
        list(
            read_git_blobs(
                GitRunner(),
                repository.root,
                repository.root,
                [blob],
                object_format="sha1",
                maximum_blob=5,
                charge=charge,
            )
        )
    assert charged == [line, line + 5 + 1]


@pytest.mark.parametrize(
    ("size", "error", "message"),
    (
        ("9" * 19, ValueError, "byte budget of one source"),
        ("1" + "0" * 19, CommandOutputLimit, "exceeded"),
    ),
    ids=("nineteen digits", "twenty digits"),
)
def test_a_description_is_as_long_as_the_largest_size_and_no_longer(
    tmp_path: Path, size: str, error: type[Exception], message: str
) -> None:
    """A size that no file of a system can have ends the read before it is a number."""
    repository = GitRepository.create(tmp_path / "repository")
    file = repository.write_bytes("file", b"12345")
    blob = repository.git_command("hash-object", "-w", str(file)).stdout.strip()
    runner = _delegate(tmp_path / "tools", f"echo '{blob} blob {size}'; exit 0;;")
    with pytest.raises(error, match=message):
        _read(repository, [blob], runner=runner)


@pytest.mark.parametrize(
    ("body", "message"),
    (
        ("/usr/bin/git \"$@\" | /usr/bin/sed '1d'; exit 0;;", "does not describe each blob"),
        ("/usr/bin/git \"$@\" | /usr/bin/sed 's/.* //'; exit 0;;", "Git has no blob"),
        (
            "case \"$*\" in *--batch) /usr/bin/git \"$@\" | /usr/bin/tr 'x' 'y'; exit 0;; esac;;",
            "differ from the Git object identity",
        ),
        (
            'case "$*" in *--batch) /usr/bin/tac | /usr/bin/git "$@"; exit 0;; esac;;',
            "answers for another blob",
        ),
    ),
    ids=("a line less", "only the sizes", "other bytes", "another order"),
)
def test_an_answer_that_does_not_fit_the_question_is_refused(
    tmp_path: Path, body: str, message: str
) -> None:
    """A program that answers wrongly is found by the names, the lengths and the hashes."""
    repository = GitRepository.create(tmp_path / "repository")
    names = []
    for number, content in enumerate((b"xxx", b"zzz")):
        file = repository.write_bytes(f"file{number}", content)
        names.append(repository.git_command("hash-object", "-w", str(file)).stdout.strip())
    with pytest.raises(ValueError, match=message):
        _read(repository, names, runner=_delegate(tmp_path / "tools", body))
