# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the shared opening and closing reads
"""Change real files between the opening and the closing of a scope."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_context_owner_implementation import implementation_budget

import rigor_foundry
from rigor_foundry.context_owner_implementation import (
    installed_owner_implementation,
    observe_owner_implementation,
)
from rigor_foundry.observation_scope import (
    ObservationScope,
    observation_scope,
    require_open_owner,
)


class CountedFile:
    """A real file that counts how often it was read."""

    def __init__(self, path: Path, text: str, order: list[str]) -> None:
        """Write the file."""
        self.path = path
        self.order = order
        path.write_text(text, encoding="utf-8")

    def text(self) -> str:
        """Read the file as it is now."""
        self.order.append(self.path.name)
        return self.path.read_text(encoding="utf-8")

    def through(self, scope: ObservationScope) -> str:
        """Read the file within a scope."""
        return scope.read(("text", self.path), self.text, refusal=f"{self.path.name} changed")


def test_a_source_is_read_once_at_the_opening_and_once_at_the_closing(tmp_path: Path) -> None:
    """However many observers need it, and the source that was read last is repeated first."""
    order: list[str] = []
    first = CountedFile(tmp_path / "first", "1", order)
    second = CountedFile(tmp_path / "second", "2", order)
    with observation_scope() as scope:
        assert [first.through(scope), second.through(scope), first.through(scope)] == [
            "1",
            "2",
            "1",
        ]
        with observation_scope(scope) as inner:
            assert inner is scope
            assert second.through(inner) == "2"
        assert order == ["first", "second"]
    assert order == ["first", "second", "second", "first"]


def test_a_change_is_refused_at_the_closing_by_whoever_opened_the_scope(tmp_path: Path) -> None:
    """The observer below cannot know it yet, so nothing of it may leave before."""
    file = CountedFile(tmp_path / "source", "before", [])
    reached = []
    with pytest.raises(ValueError, match="source changed"), observation_scope() as scope:
        with observation_scope(scope) as inner:
            file.through(inner)
            file.path.write_text("after", encoding="utf-8")
        reached.append(file.through(scope))
    assert reached == ["before"]


def test_a_source_that_cannot_be_read_again_refuses_with_its_own_error(tmp_path: Path) -> None:
    """A file that is gone at the closing is no agreement."""
    file = CountedFile(tmp_path / "source", "here", [])
    with pytest.raises(FileNotFoundError), observation_scope() as scope:
        file.through(scope)
        file.path.unlink()


def test_the_error_of_the_body_stands_and_nothing_is_read_again(tmp_path: Path) -> None:
    """A refusal inside is not hidden by what the closing would have found."""
    order: list[str] = []
    file = CountedFile(tmp_path / "source", "before", order)
    with pytest.raises(LookupError, match="refused inside"), observation_scope() as scope:
        file.through(scope)
        file.path.write_text("after", encoding="utf-8")
        raise LookupError("refused inside")
    assert order == ["source"]
    with pytest.raises(RuntimeError, match="takes no further source"):
        file.through(scope)


def test_a_scope_that_closes_or_has_ended_takes_no_source(tmp_path: Path) -> None:
    """Nobody would repeat that read, so it cannot pass for a proven one."""
    file = CountedFile(tmp_path / "source", "text", [])
    with observation_scope() as ended:
        file.through(ended)
    with pytest.raises(RuntimeError, match="takes no further source"):
        file.through(ended)

    looks: list[str] = []
    with (
        pytest.raises(RuntimeError, match="takes no further source"),
        observation_scope() as scope,
    ):

        def nested() -> str:
            """Use the scope again in the read that the closing repeats."""
            looks.append("look")
            return file.text() if len(looks) == 1 else file.through(scope)

        scope.read(("nested",), nested, refusal="never compared")
    assert len(looks) == 2


def test_a_directory_that_gives_way_to_another_one_is_refused(tmp_path: Path) -> None:
    """The first one stays open, so the new one cannot even have its number."""
    path = tmp_path / "root"
    path.mkdir()
    opening = path.stat().st_ino
    with (
        pytest.raises(ValueError, match="another root"),
        observation_scope() as scope,
    ):
        scope.directory(path, refusal="another root")
        scope.directory(path, refusal="the first refusal stands")
        path.rmdir()
        path.mkdir()
        assert path.stat().st_ino != opening
    with pytest.raises(RuntimeError, match="takes no further source"):
        scope.directory(path, refusal="too late")


def test_a_directory_may_change_inside_and_leaves_no_open_handle(tmp_path: Path) -> None:
    """Only the directory itself is held; what is in it belongs to other reads."""
    before = len(os.listdir("/proc/self/fd"))
    with observation_scope() as scope:
        scope.directory(tmp_path, refusal="another root")
        (tmp_path / "new").write_text("text", encoding="utf-8")
        assert len(os.listdir("/proc/self/fd")) == before + 1
    assert len(os.listdir("/proc/self/fd")) == before


def test_a_derived_value_is_computed_once_and_its_reads_are_repeated(tmp_path: Path) -> None:
    """The closing reads the source again and does not compute the value again."""
    order: list[str] = []
    file = CountedFile(tmp_path / "source", "text", order)
    with observation_scope() as scope:

        def length() -> int:
            """Count the characters of the file."""
            order.append("computed")
            return len(file.through(scope))

        assert [scope.derived(("length", file.path), length) for _ in range(3)] == [4, 4, 4]
        assert order == ["computed", "source"]
    assert order == ["computed", "source", "source"]
    with pytest.raises(RuntimeError, match="takes no further source"):
        scope.derived(("length", file.path), length)


def test_a_derived_value_falls_with_the_read_that_it_follows_from(tmp_path: Path) -> None:
    """It leaves the scope only when the source still agrees."""
    file = CountedFile(tmp_path / "source", "before", [])
    with pytest.raises(ValueError, match="source changed"), observation_scope() as scope:
        assert scope.derived(("length",), lambda: len(file.through(scope))) == 6
        file.path.write_text("after", encoding="utf-8")


def test_a_computation_that_refuses_is_not_remembered(tmp_path: Path) -> None:
    """The next observer hears the same refusal and no value that was never computed."""
    file = CountedFile(tmp_path / "source", "no number", [])
    with observation_scope() as scope:
        for _ in range(2):
            with pytest.raises(ValueError, match="invalid literal"):
                scope.derived(("number",), lambda: int(file.through(scope)))


@contextmanager
def _locked(order: list[str], lock: Path) -> Iterator[None]:
    """Hold a real lock file, and refuse when it is not there any more at the end."""
    lock.touch(exist_ok=False)
    order.append("locked")
    try:
        yield
    finally:
        order.append("freed")
        lock.unlink()


def test_a_block_is_entered_once_and_left_after_the_last_closing_read(tmp_path: Path) -> None:
    """So it holds for every read, and a second observer enters nothing."""
    order: list[str] = []
    lock = tmp_path / "lock"
    file = CountedFile(tmp_path / "source", "text", order)
    with observation_scope() as scope:
        for _ in range(2):
            scope.around(("lock", lock), lambda: _locked(order, lock))
            file.through(scope)
    assert order == ["locked", "source", "source", "freed"]
    assert not lock.exists()
    with pytest.raises(RuntimeError, match="takes no further source"):
        scope.around(("lock", lock), lambda: _locked(order, lock))
    assert not lock.exists()


def test_a_block_that_cannot_begin_is_not_held(tmp_path: Path) -> None:
    """Its error reaches the observer, and the scope neither leaves nor remembers it."""
    order: list[str] = []
    lock = tmp_path / "lock"
    lock.touch()
    with observation_scope() as scope:
        with pytest.raises(FileExistsError):
            scope.around(("lock", lock), lambda: _locked(order, lock))
        lock.unlink()
        scope.around(("lock", lock), lambda: _locked(order, lock))
    assert order == ["locked", "freed"]


@pytest.mark.parametrize("fails", (False, True), ids=("body holds", "body fails"))
def test_a_block_that_ends_with_an_error_refuses_the_scope(tmp_path: Path, fails: bool) -> None:
    """An error of the body is not lost; it stands behind the one of the block."""
    lock = tmp_path / "lock"
    with pytest.raises(FileNotFoundError) as refused, observation_scope() as scope:
        scope.around(("lock", lock), lambda: _locked([], lock))
        lock.unlink()
        if fails:
            raise LookupError("refused inside")
    assert isinstance(refused.value.__context__, LookupError) is fails


def test_a_block_is_left_when_the_body_or_the_closing_refuses(tmp_path: Path) -> None:
    """Nothing stays locked, and the refusal is the one of the body or of the source."""
    lock = tmp_path / "lock"
    with pytest.raises(LookupError, match="refused inside"), observation_scope() as scope:
        scope.around(("lock", lock), lambda: _locked([], lock))
        raise LookupError("refused inside")
    assert not lock.exists()
    file = CountedFile(tmp_path / "source", "before", [])
    with pytest.raises(ValueError, match="source changed"), observation_scope() as scope:
        scope.around(("lock", lock), lambda: _locked([], lock))
        file.through(scope)
        file.path.write_text("after", encoding="utf-8")
    assert not lock.exists()


def test_an_owner_is_asked_now_and_once_more_when_the_scope_closes() -> None:
    """Without a scope the answer of now is the only one; a closed owner refuses each time."""
    asked: list[bool] = []
    closed = False

    def require() -> None:
        """Answer for an owner that its host can close."""
        asked.append(closed)
        if closed:
            raise ValueError("the owner is closed")

    require_open_owner(None, "owner", require)
    assert asked == [False]
    with observation_scope() as scope:
        require_open_owner(scope, "owner", require)
        assert asked[1:]
        before = len(asked)
    assert len(asked) == before + 1
    with pytest.raises(ValueError, match="the owner is closed"), observation_scope() as scope:
        require_open_owner(scope, "owner", require)
        closed = True
    for given in (None, ObservationScope()):
        with pytest.raises(ValueError, match="the owner is closed"):
            require_open_owner(given, "owner", require)


def test_the_installed_package_is_observed_now_or_twice_for_a_scope() -> None:
    """Both ways give the observation of this package, and limits are not shared."""
    budget = implementation_budget()
    package = Path(rigor_foundry.__file__).absolute().parent
    expected = observe_owner_implementation(package, budget=budget)
    assert installed_owner_implementation(None, budget=budget) == expected
    with observation_scope() as scope:
        held = installed_owner_implementation(scope, budget=budget)
        assert held == expected
        assert installed_owner_implementation(scope, budget=budget) is held
        with pytest.raises(ValueError, match="source budget"):
            installed_owner_implementation(scope, budget=implementation_budget(max_sources=2))


@pytest.mark.parametrize("change", ["rewrite", "same bytes", "nothing"])
def test_a_change_of_the_installed_package_inside_a_scope_is_refused(
    tmp_path: Path, change: str
) -> None:
    """A file that got its old bytes back is a change too, because its identity moved."""
    package = tmp_path / "installed" / "rigor_foundry"
    shutil.copytree(
        Path(rigor_foundry.__file__).parent, package, ignore=shutil.ignore_patterns("__pycache__")
    )
    program = tmp_path / "program.py"
    program.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "from rigor_foundry.context_owner_implementation import installed_owner_implementation\n"
        "from rigor_foundry.observation_scope import observation_scope\n"
        "from rigor_foundry.policy_read_budget import PolicyReadBudget1\n"
        "budget = PolicyReadBudget1.build(max_document_bytes=8 * 1024**2,"
        " max_source_bytes=8 * 1024**2, max_total_source_bytes=64 * 1024**2,"
        " max_sources=4096, max_rules=16384, max_references=65536, max_depth=32)\n"
        "file = Path(sys.argv[1]) / 'version.py'\n"
        "before = file.read_bytes()\n"
        "with observation_scope() as scope:\n"
        "    installed_owner_implementation(scope, budget=budget)\n"
        "    if sys.argv[2] != 'nothing':\n"
        "        file.write_bytes(before + b'# edited\\n')\n"
        "    if sys.argv[2] == 'same bytes':\n"
        "        file.write_bytes(before)\n"
        "print('closed')\n",
        encoding="utf-8",
    )
    # The copy is another package than the one whose coverage is measured.
    unmeasured = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("COVERAGE_", "COV_CORE_"))
    }
    ended = subprocess.run(
        [sys.executable, "-B", str(program), str(package), change],
        env={**unmeasured, "PYTHONPATH": str(package.parent)},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    if change == "nothing":
        assert (ended.returncode, ended.stdout) == (0, "closed\n"), ended.stderr
    else:
        assert ended.returncode == 1
        assert "ValueError: installed implementation changed during observation" in ended.stderr
