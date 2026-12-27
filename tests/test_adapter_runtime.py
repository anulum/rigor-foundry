# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — native-adapter sandbox runtime tests
"""Exercise the extracted native-adapter runtime through real OS boundaries."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from rigor_foundry.adapter_runtime import (
    CHILD_ENVIRONMENT,
    OUTPUT_LIMIT,
    contained,
    file_digest,
    resolved_executable,
    sandbox_contract,
    sandbox_query_seconds,
    stream_process,
    working_directory,
)
from rigor_foundry.sandbox_provenance import inspect_bubblewrap


def test_child_environment_binds_the_python_prefix_library() -> None:
    """Console-script interpreters receive a deterministic trusted loader path."""
    assert CHILD_ENVIRONMENT["LD_LIBRARY_PATH"] == str(Path(sys.prefix) / "lib")


def test_runtime_resolves_only_contained_executables_and_directories(tmp_path: Path) -> None:
    """Executable and working-directory resolution stay inside fixed trust roots."""
    repository = GitRepository.create(tmp_path / "repository")
    executable = repository.write_text("tools/check", "#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    nested = repository.root / "nested"
    nested.mkdir()

    assert resolved_executable(repository.root, "tools/check") == executable
    assert (
        resolved_executable(repository.root, "{python}").resolve()
        == Path(sys.executable).resolve()
    )
    assert working_directory(repository.root, "nested") == nested
    assert contained(nested, (repository.root,))
    assert not contained(tmp_path, (repository.root,))
    with pytest.raises(ValueError, match="outside trusted"):
        resolved_executable(repository.root, "/tmp/untrusted")
    with pytest.raises(ValueError, match="escapes"):
        working_directory(repository.root, "../outside")


# A minimal real sandbox in which this interpreter runs.
SANDBOX = ("--die-with-parent", "--new-session", "--unshare-all", "--ro-bind", "/", "/", "--")


def test_runtime_hashes_and_streams_real_bounded_process_output(tmp_path: Path) -> None:
    """File and process evidence derives from real bytes under the aggregate cap."""
    bubblewrap = inspect_bubblewrap()
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"runtime-evidence")
    assert file_digest(payload) == hashlib.sha256(b"runtime-evidence").hexdigest()

    successful = stream_process(
        (
            *SANDBOX,
            sys.executable,
            "-c",
            "import sys;sys.stdout.write('out');sys.stderr.write('err')",
        ),
        sandbox=bubblewrap,
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=HANG_GUARD_SECONDS,
    )
    assert successful.returncode == 0
    assert successful.stdout == b"out"
    assert successful.stderr == b"err"
    assert successful.output_bytes == 6
    assert not successful.truncated
    assert not successful.timed_out

    truncated = stream_process(
        (*SANDBOX, sys.executable, "-c", f"print('x' * {OUTPUT_LIMIT + 1})"),
        sandbox=bubblewrap,
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=HANG_GUARD_SECONDS,
    )
    assert truncated.returncode == 125
    assert truncated.output_bytes == OUTPUT_LIMIT
    assert truncated.truncated

    timed_out = stream_process(
        (*SANDBOX, sys.executable, "-c", "import time;time.sleep(5)"),
        sandbox=bubblewrap,
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=1,
    )
    assert timed_out.returncode == 124
    assert timed_out.timed_out

    # Bubblewrap holds the standard streams until it exits, so a command that closes
    # its own and keeps running still ends at the deadline inside the read loop.
    silent_timeout = stream_process(
        (
            *SANDBOX,
            sys.executable,
            "-c",
            "import os,time;os.close(1);os.close(2);time.sleep(5)",
        ),
        sandbox=bubblewrap,
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=1,
    )
    assert silent_timeout.returncode == 124
    assert silent_timeout.timed_out

    with pytest.raises(ValueError, match="cannot hash"):
        file_digest(tmp_path / "missing")


# Holds an inheritable pipe of its own, then lists the descriptors of a command in a real
# sandbox, once with nothing passed and once with one pipe end passed; prints the stray's
# target, the passed descriptor and its target, and both listings as one JSON document.
# Its own standard input is whatever the test gives it.
RUN_LISTINGS = """
import json
import os
import sys
from rigor_foundry.adapter_runtime import stream_process
from rigor_foundry.sandbox_provenance import inspect_bubblewrap

listing = (
    "import os\\n"
    "with os.scandir('/proc/self/fd') as entries:\\n"
    "    print(dict((entry.name, os.readlink(entry.path)) for entry in entries))\\n"
)
sandbox = ("--die-with-parent", "--new-session", "--unshare-all", "--ro-bind", "/", "/", "--")
stray, _ = os.pipe()
os.set_inheritable(stray, True)
passed, _ = os.pipe()
listings = [
    stream_process(
        (*sandbox, sys.executable, "-c", listing),
        sandbox=inspect_bubblewrap(),
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=HANG_GUARD_SECONDS,
        pass_fds=pass_fds,
    ).stdout.decode()
    for pass_fds in ((), (passed,))
]
print(json.dumps({
    "stray": os.readlink(f"/proc/self/fd/{stray}"),
    "passed": [str(passed), os.readlink(f"/proc/self/fd/{passed}")],
    "listings": listings,
}))
""".replace("HANG_GUARD_SECONDS", str(HANG_GUARD_SECONDS))


# Streams a sandboxed loop that beats into a file until it is stopped; when interrupted,
# waits a second and prints whether the beats went on.
RUN_INTERRUPTED = """
import signal
import sys
import time
from pathlib import Path
from rigor_foundry.adapter_runtime import stream_process
from rigor_foundry.sandbox_provenance import inspect_bubblewrap

signal.signal(signal.SIGINT, signal.default_int_handler)
root = Path(sys.argv[1])
loop = f"touch {root}/ready; while :; do echo beat >> {root}/beats; sleep 0.1; done"
try:
    stream_process(
        ("--die-with-parent", "--new-session", "--unshare-all", "--ro-bind", "/", "/",
         "--bind", str(root), str(root), "--", "/bin/sh", "-c", loop),
        sandbox=inspect_bubblewrap(),
        environment={"PATH": "/usr/bin:/bin"},
        timeout_seconds=HANG_GUARD_SECONDS,
    )
except KeyboardInterrupt:
    size = (root / "beats").stat().st_size
    time.sleep(1)
    print("interrupted", "running" if (root / "beats").stat().st_size > size else "stopped")
""".replace("HANG_GUARD_SECONDS", str(HANG_GUARD_SECONDS))


def test_an_interrupted_stream_ends_the_sandbox_before_it_propagates(tmp_path: Path) -> None:
    """An exception inside the read loop ends Bubblewrap's tree on its way out.

    A child streams a sandboxed loop that writes a beat every tenth of a second. Once the
    loop runs, the child gets a real SIGINT while it waits on the output; after the
    KeyboardInterrupt, it is still alive a second later, and the beats have stopped.

    Parameters
    ----------
    tmp_path : Path
        Owned allocation the sandbox may write to.
    """
    with subprocess.Popen(
        [sys.executable, "-c", RUN_INTERRUPTED, str(tmp_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            deadline = time.monotonic() + HANG_GUARD_SECONDS
            while not (tmp_path / "beats").exists() and time.monotonic() < deadline:
                assert child.poll() is None, "the child ended before its first beat"
                time.sleep(0.05)
            assert (tmp_path / "beats").exists()
            child.send_signal(signal.SIGINT)
            stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        finally:
            child.kill()
    assert child.returncode == 0, stderr
    assert stdout.decode().splitlines()[-1] == "interrupted stopped"


def test_only_passed_descriptors_reach_the_sandboxed_command() -> None:
    """A caller's own inheritable pipe and its standard input never reach the command.

    A child whose standard input is a pipe holds an inheritable pipe of its own and lists
    a sandboxed command's descriptors, once with nothing passed and once with one pipe end
    passed. The command's standard input is /dev/null both times, the passed end arrives
    under its own number, and nothing else does but the listing's own directory.
    """
    completed = subprocess.run(
        [sys.executable, "-c", RUN_LISTINGS],
        input=b"",
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout.decode().splitlines()[-1])
    passed, passed_target = report["passed"]
    for text, expected in zip(report["listings"], ({}, {passed: passed_target}), strict=True):
        listing = ast.literal_eval(text)
        assert listing["0"] == "/dev/null"
        assert all(listing[number].startswith("pipe:[") for number in ("1", "2"))
        extra = {number: target for number, target in listing.items() if int(number) > 2}
        # The listing's own open directory is the one descriptor the command added.
        (own,) = (number for number, target in extra.items() if target.endswith("/fd"))
        del extra[own]
        assert extra == expected
        assert report["stray"] not in listing.values()


@pytest.mark.parametrize(("audit_seconds", "expected"), [(1, 300), (300, 300), (900, 900)])
def test_only_a_longer_audit_limit_changes_the_sandbox_queries(
    audit_seconds: int, expected: int
) -> None:
    """A tool that may take one second still lets a busy host identify its sandbox."""
    assert sandbox_query_seconds(audit_seconds) == expected


def test_runtime_builds_a_real_descriptor_bound_sandbox_contract(tmp_path: Path) -> None:
    """The extracted owner produces an executable real Bubblewrap contract."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("control.py", "print('bounded')\n")
    repository.commit()
    command, environment, provenance, digest = sandbox_contract(
        repository.root,
        Path(sys.executable),
        repository.root,
    )
    assert command[0] == "--die-with-parent"
    assert not any(part.startswith(("/proc/", "/dev/fd/")) for part in command)
    assert "--unshare-all" in command
    assert str(repository.root) in command
    assert environment == {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"}
    assert provenance.executable_path == "/usr/bin/bwrap"
    assert len(digest) == 64


def test_runtime_binds_and_validates_profile_environment(tmp_path: Path) -> None:
    """Profile-only environment is content-bound and cannot override fixed values."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("control.py", "print('bounded')\n")
    repository.commit()
    command, _environment, _provenance, first_digest = sandbox_contract(
        repository.root,
        Path(sys.executable),
        repository.root,
        extra_environment={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/workspace/db"},
    )
    position = command.index("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
    assert command[position - 1] == "--setenv"
    assert command[position + 1] == "/workspace/db"
    _command, _environment, _provenance, changed_digest = sandbox_contract(
        repository.root,
        Path(sys.executable),
        repository.root,
        extra_environment={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/workspace/changed"},
    )
    assert changed_digest != first_digest

    for additions in (
        {"PATH": "/untrusted"},
        {"LANG": "other"},
        {"": "value"},
        {"KEY": ""},
    ):
        with pytest.raises(ValueError, match="extra environment"):
            sandbox_contract(
                repository.root,
                Path(sys.executable),
                repository.root,
                extra_environment=additions,
            )


def test_runtime_builds_profile_mount_contract_and_closes_on_invalid_cwd(
    tmp_path: Path,
) -> None:
    """Profile destinations bind descriptors and construction errors release launchers."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("control.py", "print('bounded')\n")
    repository.commit()
    descriptor = os.open(sys.executable, os.O_RDONLY)
    try:
        command, _environment, _provenance, digest = sandbox_contract(
            repository.root,
            Path(sys.executable),
            repository.root,
            repository_destination=Path("/workspace"),
            repository_identity="f" * 64,
            executable_digest=file_digest(Path(sys.executable)),
            executable_descriptor=descriptor,
        )
        assert "--ro-bind-fd" in command
        assert "/workspace" in command
        assert len(digest) == 64
        with pytest.raises(ValueError):
            sandbox_contract(
                repository.root,
                Path(sys.executable),
                tmp_path,
            )
    finally:
        os.close(descriptor)
