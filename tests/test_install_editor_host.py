# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — editor host download retry

"""Run the committed editor host download steps against a real local TLS origin.

Each test runs the action's own step script, as GitHub runs it, with curl under bash
and with PowerShell 7 under pwsh. The origin is a loopback HTTPS server with a
throwaway certificate that only these processes trust, and it really cuts a body
short, stalls, or answers 503 or 404, so every refusal is the client's own. CI's
Linux test lane sets ``RIGOR_REQUIRE_PWSH=1``, where a missing pwsh fails the
PowerShell cases instead of skipping them.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from hang_guard import HANG_GUARD_SECONDS
from tls_origin import issue_certificate

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github" / "actions" / "install-editor-host" / "action.yml"
PAYLOAD = bytes(range(256)) * 64
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()
RETRY_LINE = "editor host download attempt "
STEP_ENVIRONMENT = {
    "RF_ARCHIVE_URL": "${{ inputs.archive-url }}",
    "RF_ARCHIVE_SHA256": "${{ inputs.archive-sha256 }}",
    "RF_DOWNLOAD_TIMEOUT_SECONDS": "${{ inputs.download-timeout-seconds }}",
    "RF_DOWNLOAD_RETRY_SECONDS": "${{ inputs.download-retry-seconds }}",
}

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="the steps run here under Linux bash and pwsh"
)


@dataclass
class Origin:
    """A loopback HTTPS origin that counts the requests for each path.

    Attributes
    ----------
    url : str
        The origin's base URL.
    handshake : str
        A loopback origin that reads each client hello, then resets the connection.
    refused : str
        A loopback origin whose port refuses connections.
    certificate : Path
        The PEM certificate the clients trust.
    requests : Counter[str]
        Requests received, by path, and reset handshakes as ``handshake``.
    ranges : list[str]
        Every Range header received, which must stay empty.
    """

    url: str
    handshake: str
    refused: str
    certificate: Path
    requests: Counter[str] = field(default_factory=Counter)
    ranges: list[str] = field(default_factory=list)


@contextlib.contextmanager
def serve(directory: Path) -> Iterator[Origin]:
    """Serve the archive, and each failure the steps meet, over real TLS.

    Parameters
    ----------
    directory : Path
        Owned directory for the certificate.

    Yields
    ------
    Origin
        The running origin.
    """
    certificate, key = issue_certificate(directory, ip_addresses=("127.0.0.1",))
    stop = threading.Event()
    requests: Counter[str] = Counter()
    ranges: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        """Answer one path with its archive, failure or silence."""

        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            """Keep the test output free of request lines.

            Parameters
            ----------
            format : str
                The message format the base class passes.
            *args : object
                Its arguments.
            """

        def do_GET(self) -> None:
            """Count the request, then serve the path's behaviour."""
            requests[self.path] += 1
            if "Range" in self.headers:
                ranges.append(self.headers["Range"])
            if self.path == "/stall":
                stop.wait(HANG_GUARD_SECONDS)
                return
            if self.path == "/empty":
                self.close_connection = True
                return
            if self.path in ("/503", "/404"):
                self.send_response(int(self.path[1:]))
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            cut = self.path in ("/cut", "/reset") or (
                self.path == "/flaky" and requests[self.path] < 3
            )
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD[: len(PAYLOAD) // 2] if cut else PAYLOAD)
            self.wfile.flush()
            if cut:
                self.close_connection = True
            if self.path == "/reset":
                # A zero linger turns the close into a TCP reset in the middle of the body.
                self.connection.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
                self.connection.close()

    def reset_handshakes() -> None:
        """Read each client hello, then reset the connection before the handshake ends."""
        while not stop.is_set():
            try:
                connection, _ = handshake.accept()
            except TimeoutError:
                continue
            requests["handshake"] += 1
            # Reading first makes the reset meet the handshake, not the connect.
            connection.settimeout(5)
            connection.recv(4096)
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            connection.close()

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        refused = f"https://127.0.0.1:{probe.getsockname()[1]}"
    handshake = socket.create_server(("127.0.0.1", 0))
    handshake.settimeout(0.1)
    resetter = threading.Thread(target=reset_handshakes)
    resetter.start()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        yield Origin(
            f"https://127.0.0.1:{server.server_address[1]}",
            f"https://127.0.0.1:{handshake.getsockname()[1]}",
            refused,
            certificate,
            requests,
            ranges,
        )
    finally:
        stop.set()
        resetter.join()
        handshake.close()
        server.shutdown()
        server.server_close()
        worker.join()


@pytest.fixture
def origin(tmp_path: Path) -> Iterator[Origin]:
    """Run one origin for a test.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the certificate.

    Yields
    ------
    Origin
        The running origin.
    """
    with serve(tmp_path) as running:
        yield running


def _step(name: str) -> dict[str, Any]:
    """Return one step of the committed action, checking the inputs it reads.

    Parameters
    ----------
    name : str
        The step's name.

    Returns
    -------
    dict[str, Any]
        The step.
    """
    action = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    inputs = action["inputs"]
    assert inputs["download-timeout-seconds"]["default"] == "120"
    assert inputs["download-retry-seconds"]["default"] == "5"
    (step,) = [step for step in action["runs"]["steps"] if step["name"] == name]
    assert step["env"] == STEP_ENVIRONMENT
    return cast(dict[str, Any], step)


def _pwsh() -> str | None:
    """Return pwsh, failing where ``RIGOR_REQUIRE_PWSH=1`` requires it.

    Returns
    -------
    str | None
        The executable, or None on a machine that neither has nor requires it.
    """
    found = shutil.which("pwsh")
    if found is None and os.environ.get("RIGOR_REQUIRE_PWSH") == "1":
        raise RuntimeError("pwsh is required here but is not installed")
    return found


def _download(
    shell: str, origin: Origin, path: str, runner_temp: Path, digest: str = DIGEST
) -> subprocess.CompletedProcess[str]:
    """Run one download step as GitHub runs it, against one target of the origin.

    Parameters
    ----------
    shell : str
        ``bash`` for the Linux step or ``pwsh`` for the Windows step.
    origin : Origin
        The running origin.
    path : str
        The archive path to request, or ``handshake``, ``refused`` or ``resolve`` for
        the origins that fail before any HTTP exchange.
    runner_temp : Path
        The step's RUNNER_TEMP, where the archive lands.
    digest : str
        The expected SHA-256 of the archive.

    Returns
    -------
    subprocess.CompletedProcess[str]
        The finished step.
    """
    environment = {key: value for key, value in os.environ.items() if "proxy" not in key.lower()}
    environment.update(
        RUNNER_TEMP=str(runner_temp),
        RF_ARCHIVE_URL={
            "handshake": origin.handshake + "/archive",
            "refused": origin.refused + "/archive",
            "resolve": "https://rigor-editor-host.invalid/archive",
        }.get(path, origin.url + path),
        RF_ARCHIVE_SHA256=digest,
        RF_DOWNLOAD_TIMEOUT_SECONDS="2",
        RF_DOWNLOAD_RETRY_SECONDS="0",
        CURL_CA_BUNDLE=str(origin.certificate),
        SSL_CERT_FILE=str(origin.certificate),
        NO_PROXY="*",
    )
    script = runner_temp.parent / f"step-{shell}"
    if shell == "bash":
        script.write_text(_step("Download exact Linux archive")["run"], encoding="utf-8")
        command = ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", str(script)]
    else:
        executable = _pwsh()
        if executable is None:
            pytest.skip("pwsh is not installed and not required here")
        # GitHub's pwsh shell: stop on errors, then exit with the last native code.
        script = script.with_suffix(".ps1")
        script.write_text(
            "$ErrorActionPreference = 'stop'\n"
            + _step("Download exact Windows archive")["run"]
            + "\nif ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }\n",
            encoding="utf-8",
        )
        command = [executable, "-NoProfile", "-NonInteractive", "-Command", f". '{script}'"]
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env=environment,
    )


SHELLS = pytest.mark.parametrize("shell", ["bash", "pwsh"])


@SHELLS
def test_a_complete_archive_is_downloaded_once(shell: str, origin: Origin, tmp_path: Path) -> None:
    """A whole archive with its pinned digest is fetched in one attempt.

    Parameters
    ----------
    shell : str
        The step's shell.
    origin : Origin
        The running origin.
    tmp_path : Path
        Owned directory for RUNNER_TEMP.
    """
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    completed = _download(shell, origin, "/archive", runner_temp)
    assert completed.returncode == 0, completed.stderr
    archive = next(runner_temp.iterdir())
    assert archive.read_bytes() == PAYLOAD
    assert origin.requests["/archive"] == 1
    assert RETRY_LINE not in completed.stderr


@SHELLS
def test_two_cut_transfers_are_retried_into_one_whole_archive(
    shell: str, origin: Origin, tmp_path: Path
) -> None:
    """Two bodies cut short are each tried again from zero, never resumed.

    Parameters
    ----------
    shell : str
        The step's shell.
    origin : Origin
        The running origin.
    tmp_path : Path
        Owned directory for RUNNER_TEMP.
    """
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    completed = _download(shell, origin, "/flaky", runner_temp)
    assert completed.returncode == 0, completed.stderr
    assert next(runner_temp.iterdir()).read_bytes() == PAYLOAD
    assert origin.requests["/flaky"] == 3
    assert origin.ranges == []
    assert completed.stderr.count(RETRY_LINE) == 2
    assert "attempt 2 of 3 failed" in completed.stderr
    assert "retrying in 0 s" in completed.stderr


@SHELLS
@pytest.mark.parametrize(
    "path", ["/cut", "/reset", "/empty", "/stall", "/503", "handshake", "refused", "resolve"]
)
def test_transient_failures_are_tried_three_times_then_final(
    shell: str, path: str, origin: Origin, tmp_path: Path
) -> None:
    """Each transport failure and a server error get three attempts, then are final.

    Parameters
    ----------
    shell : str
        The step's shell.
    path : str
        The failure to meet.
    origin : Origin
        The running origin.
    tmp_path : Path
        Owned directory for RUNNER_TEMP.
    """
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    completed = _download(shell, origin, path, runner_temp)
    assert completed.returncode != 0
    if path not in ("refused", "resolve"):
        received = origin.requests[path]
        # .NET repeats a request itself when its connection closes before any response,
        # so pwsh's attempts are counted by its retry lines, not by the origin.
        assert received == 3 if shell == "bash" or path != "/empty" else received >= 3
    assert completed.stderr.count(RETRY_LINE) == 2
    if shell == "bash":
        exit_code = {
            "/cut": "18",
            "/reset": "56",
            "/empty": "52",
            "/stall": "28",
            "/503": "22",
            "handshake": "35",
            "refused": "7",
            "resolve": "6",
        }[path]
        assert f"(curl exit {exit_code}, HTTP " in completed.stderr
    else:
        reason = {"/stall": "(timeout)", "/503": "(HTTP 503)"}.get(path, "(transport: ")
        assert reason in completed.stderr


@SHELLS
def test_a_client_error_is_final_and_leaves_no_earlier_archive(
    shell: str, origin: Origin, tmp_path: Path
) -> None:
    """A 404 is not tried again, and a stale archive from before is removed first.

    Parameters
    ----------
    shell : str
        The step's shell.
    origin : Origin
        The running origin.
    tmp_path : Path
        Owned directory for RUNNER_TEMP.
    """
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    for name in ("editor-host.tar.gz", "editor-host.zip"):
        (runner_temp / name).write_bytes(PAYLOAD)
    completed = _download(shell, origin, "/404", runner_temp)
    assert completed.returncode != 0
    assert origin.requests["/404"] == 1
    assert RETRY_LINE not in completed.stderr
    archive = "editor-host.tar.gz" if shell == "bash" else "editor-host.zip"
    assert not (runner_temp / archive).exists()


@SHELLS
def test_an_archive_that_cannot_be_written_is_final(
    shell: str, origin: Origin, tmp_path: Path
) -> None:
    """A local write failure is not a transport failure and is not tried again.

    Parameters
    ----------
    shell : str
        The step's shell.
    origin : Origin
        The running origin.
    tmp_path : Path
        Owned directory for RUNNER_TEMP.
    """
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir(mode=0o500)
    try:
        completed = _download(shell, origin, "/archive", runner_temp)
    finally:
        runner_temp.chmod(0o700)
    assert completed.returncode != 0
    assert origin.requests["/archive"] == 1
    assert RETRY_LINE not in completed.stderr


@SHELLS
def test_an_archive_with_another_digest_is_refused_without_a_retry(
    shell: str, origin: Origin, tmp_path: Path
) -> None:
    """A complete transfer whose bytes differ from the pin is final.

    Parameters
    ----------
    shell : str
        The step's shell.
    origin : Origin
        The running origin.
    tmp_path : Path
        Owned directory for RUNNER_TEMP.
    """
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    completed = _download(shell, origin, "/archive", runner_temp, digest="0" * 64)
    assert completed.returncode != 0
    assert origin.requests["/archive"] == 1
    assert RETRY_LINE not in completed.stderr
    refusal = "FAILED" if shell == "bash" else "Editor host archive digest differs"
    assert refusal in completed.stdout + completed.stderr
