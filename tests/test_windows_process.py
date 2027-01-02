# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — native public process execution contracts
"""Exercise explicit public command validation and actual bounded native execution."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import TypedDict

from rigor_foundry.trusted_executable import CommandOutputLimit
from rigor_foundry.windows_handles import WindowsDirectory
from rigor_foundry.windows_process import run_windows_process


class NativeCommandOptions(TypedDict, total=False):
    """Explicit typed public arguments used by the invalid-input cases."""

    executable: Path
    arguments: tuple[str, ...]
    image_handle: int
    environment: dict[str, str]
    cwd: Path
    timeout_seconds: int
    output_limit: int


class NativeCommandArgumentTests(unittest.TestCase):
    """Reject malformed explicit commands before opening any native resources."""

    def test_invalid_command_inputs_are_rejected(self) -> None:
        """Check each independent public argument constraint with an explicitly invalid input."""
        root = Path.cwd()
        executable = root / "unused.exe"
        cases: tuple[NativeCommandOptions, ...] = (
            {"executable": Path("relative.exe")},
            {"cwd": Path("relative-directory")},
            {"timeout_seconds": True},
            {"timeout_seconds": 0},
            {"output_limit": True},
            {"output_limit": 0},
            {"arguments": ("contains\0nul",)},
            {"environment": {"": "value"}},
            {"environment": {"invalid=name": "value"}},
            {"environment": {"name": "contains\0nul"}},
            {"environment": {"Name": "one", "NAME": "two"}},
        )
        for changes in cases:
            options: NativeCommandOptions = {
                "executable": executable,
                "arguments": (),
                "image_handle": 0,
                "environment": {},
                "cwd": root,
                "timeout_seconds": 1,
                "output_limit": 1,
            }
            options.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                run_windows_process(**options)


@unittest.skipUnless(
    sys.platform == "win32", "requires actual Windows native process and job APIs"
)
class WindowsProcessTests(unittest.TestCase):
    """Pin the actual installed Python image while exercising real child process outcomes."""

    def setUp(self) -> None:
        """Retain the actual interpreter image and a private test working directory."""
        temporary = tempfile.TemporaryDirectory(prefix="rigor-native-process-contract-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.python = Path(sys.base_prefix) / "python.exe"
        self.assertTrue(self.python.is_file())
        self.environment = dict(os.environ)
        directory = WindowsDirectory(self.python.parent)
        self.addCleanup(directory.close)
        self.image = directory.open_file(self.python.name)
        self.addCleanup(self.image.close)

    def run_python(
        self, source: str, *, timeout: int = 10, limit: int = 4096, given: bytes = b""
    ) -> tuple[int, bytes, bytes]:
        """Execute actual Python code under the public pinned-image runner."""
        return run_windows_process(
            self.python,
            ("-I", "-c", source),
            image_handle=self.image.handle,
            environment=self.environment,
            cwd=self.root,
            timeout_seconds=timeout,
            output_limit=limit,
            standard_input=given,
        )

    def test_actual_exit_status_and_independent_streams(self) -> None:
        """Compare actual nonzero status and raw streams with a standard subprocess reference."""
        source = "import sys;sys.stdout.buffer.write(b'out\\x00data');sys.stderr.buffer.write(b'err\\r\\n');sys.exit(7)"
        reference = subprocess.run(
            [str(self.python), "-I", "-c", source],
            cwd=self.root,
            env=self.environment,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            self.run_python(source), (reference.returncode, reference.stdout, reference.stderr)
        )
        self.assertEqual(reference.returncode, 7)

    def test_empty_output_and_literal_arguments(self) -> None:
        """Return empty streams and preserve literal CRT argv bytes through the same native owner."""
        self.assertEqual(self.run_python("pass"), (0, b"", b""))
        values = ("with spaces", 'contains"quote', "trailing\\", "")
        source = "import sys;sys.stdout.buffer.write(repr(sys.argv[1:]).encode('utf-8'))"
        result = run_windows_process(
            self.python,
            ("-I", "-c", source, *values),
            image_handle=self.image.handle,
            environment=self.environment,
            cwd=self.root,
            timeout_seconds=10,
            output_limit=4096,
        )
        self.assertEqual(result, (0, repr(list(values)).encode(), b""))

    def test_actual_output_bound_and_deadline(self) -> None:
        """Bound actual child output and elapsed execution without substituting clock or pipe results."""
        with self.assertRaisesRegex(CommandOutputLimit, "output limit"):
            self.run_python("import sys;sys.stdout.buffer.write(b'x'*4096)", limit=32)
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            self.run_python("import time;time.sleep(10)", timeout=1)
        self.assertEqual(self.run_python("pass"), (0, b"", b""))

    def test_a_program_reads_its_whole_input_and_then_the_end(self) -> None:
        """The input is longer than the pipe, and the program answers while it still reads."""
        given = bytes(range(256)) * 1200
        source = (
            "import sys\n"
            "while piece := sys.stdin.buffer.read(1000):\n"
            "    sys.stdout.buffer.write(piece[::-1]); sys.stdout.buffer.flush()\n"
        )
        expected = b"".join(
            given[start : start + 1000][::-1] for start in range(0, len(given), 1000)
        )
        result = self.run_python(source, given=given, limit=len(given), timeout=60)
        self.assertEqual(result, (0, expected, b""))
        count = "import sys;print(len(sys.stdin.buffer.read()))"
        for length in (0, 1, 4096, 65536):
            with self.subTest(length=length):
                self.assertEqual(
                    self.run_python(count, given=b"x" * length)[:2],
                    (0, f"{length}\r\n".encode("ascii")),
                )

    def test_a_program_may_end_or_hang_without_reading_its_input(self) -> None:
        """Its exit status decides when it ends, and the deadline when it does not."""
        given = b"x" * 1_000_000
        self.assertEqual(
            self.run_python("import sys;print('done');sys.exit(5)", given=given),
            (5, b"done\r\n", b""),
        )
        closed = "import os,time;os.close(0);time.sleep(1);print('later')"
        self.assertEqual(self.run_python(closed, given=given), (0, b"later\r\n", b""))
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            self.run_python("import time;time.sleep(30)", given=given, timeout=1)

    def test_missing_working_directory_preserves_actual_launch_failure(self) -> None:
        """Propagate the genuine CreateProcessW failure and release all partially prepared resources."""
        with self.assertRaises(OSError):
            run_windows_process(
                self.python,
                ("-I", "-c", "pass"),
                image_handle=self.image.handle,
                environment=self.environment,
                cwd=self.root / "missing",
                timeout_seconds=10,
                output_limit=4096,
            )
        self.assertEqual(self.run_python("pass"), (0, b"", b""))

    def test_invalid_caller_handle_preserves_actual_os_error(self) -> None:
        """Keep the genuine kernel invalid-handle result for an explicitly invalid public argument."""
        with self.assertRaises(OSError) as failure:
            run_windows_process(
                self.python,
                (),
                image_handle=-3,
                environment=self.environment,
                cwd=self.root,
                timeout_seconds=10,
                output_limit=4096,
            )
        self.assertEqual(getattr(failure.exception, "winerror", None), 6)
