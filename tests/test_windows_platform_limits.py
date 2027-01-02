# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — POSIX-only guards and Windows Git limits on actual Windows
"""Call the POSIX-only opener and the Windows Git branch on an actual Windows host.

The public POSIX descriptor opener refuses a platform without no-follow directory
descriptors before opening anything. On Windows that refusal is the real
behaviour. The gate CLI also refuses a consented native audit before execution.
The trusted runner also exercises the installed Windows Git with commands
that fail or outlive their limits.
"""

from __future__ import annotations

import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.stable_reads import open_directory_no_follow
from rigor_foundry.tier0_repository import RepoKind, read_committed_tree
from rigor_foundry.trusted_executable import open_trusted_executable


def _remove_tree(path: Path, *, patience_seconds: float = 10.0) -> None:
    """Remove a test-owned tree, retrying only a transient sharing violation.

    A just-stopped native process or a file scanner can hold a handle briefly after the
    test's last use, so Windows reports error 32. Any other error, or a violation that
    lasts past ``patience_seconds``, still fails the test.
    """
    deadline = time.monotonic() + patience_seconds
    while True:
        try:
            shutil.rmtree(path)
            return
        except PermissionError as error:
            if getattr(error, "winerror", None) != 32 or time.monotonic() >= deadline:
                raise
            time.sleep(0.25)


@unittest.skipUnless(sys.platform == "win32", "requires actual Windows")
class WindowsPlatformLimitTests(unittest.TestCase):
    """Exercise refusals that only a platform without POSIX descriptors reaches."""

    def setUp(self) -> None:
        """Allocate one owned temporary directory."""
        self.root = Path(tempfile.mkdtemp(prefix="rigor-platform-limits-")).resolve()
        self.addCleanup(_remove_tree, self.root)

    def test_posix_descriptor_opener_refuses_before_opening(self) -> None:
        """The public opener names the missing capability and leaves the directory alone."""
        before = sorted(self.root.iterdir())
        with self.assertRaisesRegex(RuntimeError, "platform lacks no-follow descriptor traversal"):
            open_directory_no_follow(self.root)
        self.assertEqual(sorted(self.root.iterdir()), before)

    def test_native_gate_without_bubblewrap_leaves_the_repository_untouched(self) -> None:
        """Refuse a consented audit before the declared command can run."""
        worktree = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        repository = GitRepository.create(worktree / "repository")
        repository.write_text(
            "controls/native.py",
            "from pathlib import Path\nPath('native-marker.txt').touch()\n",
        )
        repository.write_policy(
            native_audits=[
                {
                    "name": "native-boundary",
                    "command": ["{python}", "controls/native.py"],
                    "timeout_seconds": 10,
                    "scope": "full",
                    "working_directory": ".",
                    "required": True,
                    "domains": ["application-security"],
                }
            ]
        )
        head = repository.commit()
        tree = repository.git_command("write-tree").stdout

        self.assertEqual(
            repository.git_command("status", "--porcelain", "--untracked-files=all").stdout,
            "",
        )
        refused = repository.run_audit(
            "gate",
            "--root",
            ".",
            "--policy",
            "rigor-foundry-policy.json",
            "--mode",
            "observe",
            "--allow-native-audits",
            "--output",
            "gate.json",
        )

        self.assertEqual(refused.returncode, 2)
        self.assertEqual(refused.stdout, "")
        self.assertEqual(
            refused.stderr,
            "repository audit error: native audits require /usr/bin/bwrap for read-only isolation\n",
        )
        self.assertEqual(repository.git_command("rev-parse", "HEAD").stdout.strip(), head)
        self.assertEqual(repository.git_command("write-tree").stdout, tree)
        self.assertEqual(
            repository.git_command("status", "--porcelain", "--untracked-files=all").stdout,
            "",
        )
        self.assertFalse((repository.root / "native-marker.txt").exists())
        self.assertFalse((repository.root / "gate.json").exists())

    def test_trusted_executable_requires_native_no_follow_primitives(self) -> None:
        """Refuse the running Python executable when component-safe open is unavailable."""
        executable = Path(sys.executable).resolve(strict=True)

        with self.assertRaisesRegex(
            RuntimeError, r"^component-safe executable inspection is unavailable$"
        ):
            open_trusted_executable(
                executable,
                required_owner_uid=0,
                forbidden_mode_bits=0,
                require_single_link=False,
            ).close()

    def test_windows_git_branch_reports_a_real_failing_command(self) -> None:
        """A real non-zero Git exit is refused when the caller requires success."""
        runner = GitRunner()
        runner.run(self.root, "init", "--initial-branch=main")
        with self.assertRaisesRegex(
            RuntimeError, r"trusted Git command failed with exit status 128"
        ):
            runner.run(self.root, "rev-parse", "--verify", "refs/heads/rigor-absent")
        unchecked = runner.run(
            self.root, "rev-parse", "--verify", "refs/heads/rigor-absent", check=False
        )
        self.assertEqual(unchecked.returncode, 128)

    def test_windows_git_branch_runs_a_series(self) -> None:
        """Each command of a series keeps its own full proof on Windows."""
        runner = GitRunner()
        with runner.series():
            runner.run(self.root, "init", "--initial-branch=main")
            head = runner.run(self.root, "symbolic-ref", "HEAD")
        self.assertEqual(head.stdout, b"refs/heads/main\n")

    def test_windows_git_branch_gives_git_its_input(self) -> None:
        """Git answers for every name that it is given, and for none without an input."""
        runner = GitRunner()
        runner.run(self.root, "init", "--initial-branch=main")
        names = [f"{number:040x}" for number in range(4000)]
        answer = runner.run(
            self.root,
            "cat-file",
            "--batch-check",
            standard_input="".join(f"{name}\n" for name in names).encode("ascii"),
        )
        self.assertEqual(
            answer.stdout.decode("ascii").split(),
            [word for name in names for word in (name, "missing")],
        )
        self.assertEqual(runner.run(self.root, "cat-file", "--batch-check").stdout, b"")

    def test_committed_files_are_read_ahead_with_their_exact_bytes(self) -> None:
        """Two files come from one answer of Git, without a changed line end or byte."""
        worktree = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        repository = GitRepository.create(worktree / "r")
        files = {"all.bin": bytes(range(256)) * 300, "ends.txt": b"one\r\ntwo\nthree\x1a\r\n"}
        for name, content in files.items():
            repository.write_bytes(name, content)
        repository.commit()
        tree = read_committed_tree(GitRunner(), "r", repository.root, RepoKind.FLAGSHIP)
        tree.read_ahead(files)
        shutil.move(repository.root / ".git/objects", worktree / "moved")
        try:
            self.assertEqual({name: tree.blob(name) for name in files}, files)
        finally:
            shutil.move(worktree / "moved", repository.root / ".git/objects")

    def test_windows_git_branch_reports_a_real_command_beyond_its_limit(self) -> None:
        """A real Git daemon that keeps serving is stopped at the one-second limit."""
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with self.assertRaisesRegex(
            RuntimeError, r"trusted Git command exceeded the 1-second limit"
        ) as failure:
            GitRunner().run(
                self.root,
                "daemon",
                "--listen=127.0.0.1",
                f"--port={port}",
                f"--base-path={self.root}",
                timeout_seconds=1,
            )
        self.assertIsInstance(failure.exception.__cause__, TimeoutError)


@unittest.skipUnless(sys.platform == "win32", "requires actual Windows")
class WindowsTreeRemovalTests(unittest.TestCase):
    """Prove the cleanup helper waits out only a real, ending sharing violation."""

    def setUp(self) -> None:
        """Allocate one owned directory holding one file."""
        self.root = Path(tempfile.mkdtemp(prefix="rigor-tree-removal-"))
        self.held = self.root / "held.bin"
        self.held.write_bytes(b"held")

    def tearDown(self) -> None:
        """Remove whatever a refusal case left behind."""
        if self.held.exists():
            os.chmod(self.held, stat.S_IWRITE | stat.S_IREAD)
        shutil.rmtree(self.root, ignore_errors=True)

    def test_a_sharing_violation_that_ends_is_waited_out(self) -> None:
        """An open handle without delete sharing blocks removal until it is closed."""
        handle = self.held.open("rb")
        release = threading.Timer(0.5, handle.close)
        release.start()
        try:
            _remove_tree(self.root)
        finally:
            release.cancel()
            handle.close()
        self.assertFalse(self.root.exists())

    def test_a_lasting_sharing_violation_still_fails(self) -> None:
        """A violation that outlasts the patience is raised with its own error code."""
        with self.held.open("rb"), self.assertRaises(PermissionError) as failure:
            _remove_tree(self.root, patience_seconds=0.5)
        self.assertEqual(getattr(failure.exception, "winerror", None), 32)
        self.assertTrue(self.root.exists())

    def test_another_permission_error_is_not_retried(self) -> None:
        """A read-only file's access denial is raised at once, not waited on."""
        os.chmod(self.held, stat.S_IREAD)
        started = time.monotonic()
        with self.assertRaises(PermissionError) as failure:
            _remove_tree(self.root)
        self.assertEqual(getattr(failure.exception, "winerror", None), 5)
        self.assertLess(time.monotonic() - started, 5)
