# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the pinned strace installer against the real host and origin
"""Verify the strace pins against the installed host, dpkg and Ubuntu's own pool."""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from syscall_stop import strace_executable
from tls_origin import issue_certificate

from tools.install_strace import (
    LIBUNWIND,
    STRACE,
    download,
    installed_version,
    main,
    packages_to_retain,
    retain,
    verify_installed,
    verify_package,
)


def test_the_host_runs_the_pinned_strace(capsys: pytest.CaptureFixture[str]) -> None:
    """The installed strace is the pinned version and its executable the pinned bytes."""
    strace_executable()
    assert main(["--verify-installed"]) == 0
    assert capsys.readouterr().out == f"verified installed strace {STRACE.version}\n"


def test_dpkg_versions_and_the_closed_dependency_set() -> None:
    """Real dpkg answers decide what is retained; only libunwind8 may come from a pin."""
    found = {name: installed_version(name) for name in ("libc6", LIBUNWIND.name)}
    assert found["libc6"] is not None and " " not in found["libc6"]
    assert installed_version("rigor-foundry-no-such-package") is None
    expected = (STRACE,) if found[LIBUNWIND.name] is not None else (LIBUNWIND, STRACE)
    assert packages_to_retain(found) == expected
    assert packages_to_retain({**found, LIBUNWIND.name: None}) == (LIBUNWIND, STRACE)
    with pytest.raises(RuntimeError, match="missing and not pinned: libc6"):
        packages_to_retain({**found, "libc6": None})


def test_altered_packages_and_installations_are_refused() -> None:
    """Wrong bytes, a wrong version and a wrong installed file all fail closed."""
    with pytest.raises(ValueError, match="strace package size"):
        verify_package(STRACE, b"untrusted package")
    with pytest.raises(ValueError, match="strace package digest"):
        verify_package(STRACE, bytes(STRACE.size))
    with pytest.raises(RuntimeError, match="is not the pinned"):
        verify_installed(STRACE, "0.0-0")
    strace_executable()
    other = dataclasses.replace(STRACE, installed_digest="0" * 64)
    with pytest.raises(RuntimeError, match="does not match the pinned digest"):
        verify_installed(other, STRACE.version)


@pytest.fixture(scope="session")
def cli_packages(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Retain the pinned packages once per session through the real command line.

    Every test that needs the real strace package reads it from here, so the session
    fetches it from Ubuntu Security once; CI's install step makes the same download
    minutes earlier in the same job.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Session-scoped temporary directories.

    Returns
    -------
    Path
        The directory the command line retained the packages in.
    """
    directory = tmp_path_factory.mktemp("strace-packages") / "cli"
    assert main(["--destination-dir", str(directory)]) == 0
    return directory


def test_the_pinned_packages_download_and_are_retained_from_ubuntu(
    tmp_path: Path, cli_packages: Path
) -> None:
    """Both pinned packages come from Ubuntu Security with their exact bytes.

    Parameters
    ----------
    tmp_path : Path
        Owned retention directory.
    cli_packages : Path
        The packages the command line retained this session.
    """
    retained = retain(LIBUNWIND, download(LIBUNWIND), tmp_path / "packages")
    assert retained.name == LIBUNWIND.file_name
    assert hashlib.sha256(retained.read_bytes()).hexdigest() == LIBUNWIND.digest
    assert oct(retained.stat().st_mode & 0o777) == "0o600"
    strace_package = cli_packages / STRACE.file_name
    assert hashlib.sha256(strace_package.read_bytes()).hexdigest() == STRACE.digest


# Retains the real strace package, handed over as a file, with the kernel's file-size
# limit below it, so the write fails with EFBIG; the limit is lifted before the child
# reports.
_RETAIN_UNDER_FILE_SIZE_LIMIT = """
import resource
import signal
import sys
from pathlib import Path

from tools.install_strace import STRACE, retain

payload = Path(sys.argv[2]).read_bytes()
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, hard))
try:
    retain(STRACE, payload, Path(sys.argv[1]))
    outcome = "retained"
except OSError as exc:
    outcome = f"OSError|{exc.errno}"
finally:
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
print(outcome)
"""


def test_a_refused_write_leaves_no_partial_package(tmp_path: Path, cli_packages: Path) -> None:
    """A package write the kernel refuses leaves neither the package nor its temporary file.

    Parameters
    ----------
    tmp_path : Path
        Owned retention directory, which must stay empty.
    cli_packages : Path
        The real strace package retained this session.
    """
    package = cli_packages / STRACE.file_name
    completed = subprocess.run(
        [sys.executable, "-c", _RETAIN_UNDER_FILE_SIZE_LIMIT, str(tmp_path), str(package)],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == f"OSError|{errno.EFBIG}"
    assert list(tmp_path.iterdir()) == []


# Downloads strace through the environment's HTTPS proxy, which urllib honours,
# and reports the refusal with the kind of error behind it.
_DOWNLOAD_THROUGH_THE_PROXY = """
from tools.install_strace import STRACE, download

try:
    download(STRACE)
    outcome = "downloaded"
except RuntimeError as exc:
    outcome = f"{exc}|{type(exc.__cause__).__name__}"
print(outcome)
"""


def _download_through(
    environment: dict[str, str],
) -> tuple[subprocess.CompletedProcess[str], float]:
    """Run the real download in a child that uses the given proxy settings.

    Parameters
    ----------
    environment : dict[str, str]
        The child's environment.

    Returns
    -------
    tuple[subprocess.CompletedProcess[str], float]
        The finished child and its wall-clock seconds.
    """
    started = time.monotonic()
    completed = subprocess.run(
        [sys.executable, "-c", _DOWNLOAD_THROUGH_THE_PROXY],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        cwd=Path(__file__).resolve().parents[1],
        env=environment,
    )
    return completed, time.monotonic() - started


def test_transport_failures_are_tried_five_times_then_reported() -> None:
    """A proxy that drops every connection is tried exactly five times, then reported.

    The proxy is a real loopback listener that accepts each connection and closes it
    before answering, so every attempt fails in transport; it counts the attempts, and
    the child reports one retry line per attempt that is tried again.
    """
    attempts: list[int] = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.1)
        proxy = f"http://127.0.0.1:{listener.getsockname()[1]}"
        stop = threading.Event()

        def drop() -> None:
            """Accept and close every connection until the child has finished."""
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                attempts.append(1)
                connection.close()

        worker = threading.Thread(target=drop)
        worker.start()
        environment = {
            **os.environ,
            "HTTPS_PROXY": proxy,
            "https_proxy": proxy,
            "NO_PROXY": "",
            "no_proxy": "",
        }
        try:
            completed, _ = _download_through(environment)
        finally:
            stop.set()
            worker.join()
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "cannot retrieve pinned strace package|URLError"
    assert len(attempts) == 5
    assert completed.stderr.count(_RETRY_LINE) == 4


_RETRY_LINE = "retrying the download of the strace package after a transport failure"


@contextlib.contextmanager
def ubuntu_origin(directory: Path, answer: str) -> Iterator[tuple[dict[str, str], Counter[str]]]:
    """Answer for security.ubuntu.com over real TLS, through a real CONNECT proxy.

    The proxy tunnels every CONNECT to a local origin presenting a throwaway
    certificate for security.ubuntu.com and redirect.invalid, which only the child
    trusts, through ``SSL_CERT_FILE``. The installer's URL, host and TLS checks stay
    unchanged.

    Parameters
    ----------
    directory : Path
        Owned directory for the certificate.
    answer : str
        ``reset`` (start the body, then reset the connection), ``cut`` (start the
        body, then close the connection), ``503``, ``404``, ``redirect`` (to
        redirect.invalid) or ``size`` (a wrong Content-Length).

    Yields
    ------
    tuple[dict[str, str], Counter[str]]
        The child's environment, and the requests the origin received, by host.
    """
    certificate, key = issue_certificate(
        directory, dns_names=("security.ubuntu.com", "redirect.invalid")
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    requests: Counter[str] = Counter()

    class Origin(BaseHTTPRequestHandler):
        """Answer one request inside the tunnel as the test asks."""

        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            """Count the request by host, then answer it."""
            host = self.headers["Host"]
            requests[host] += 1
            if answer in ("503", "404"):
                self.send_response(int(answer))
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif answer == "redirect" and host == "security.ubuntu.com":
                self.send_response(302)
                self.send_header("Location", "https://redirect.invalid/redirected.deb")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif answer == "size":
                self.send_response(200)
                self.send_header("Content-Length", "5")
                self.end_headers()
                self.wfile.write(b"short")
            elif answer == "redirect":
                # The redirect's target would answer; the installer never asks it.
                self.send_response(200)
                self.send_header("Content-Length", str(STRACE.size))
                self.end_headers()
                self.close_connection = True
            else:
                self.send_response(200)
                self.send_header("Content-Length", str(STRACE.size))
                self.end_headers()
                self.wfile.write(bytes(4096))
                self.wfile.flush()
                if answer == "cut":
                    self.close_connection = True
                    return
                # The client reads the head and starts on the body before the reset: a
                # reset that arrived first would discard the unread head on Linux.
                time.sleep(0.5)
                # A zero linger turns the close into a TCP reset in the middle of the body.
                self.connection.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                )
                self.close_connection = True

        def log_message(self, format: str, *args: object) -> None:
            """Keep the origin's request lines out of the test output.

            Parameters
            ----------
            format : str
                The message format the base class passes.
            *args : object
                Its arguments.
            """

    class Proxy(BaseHTTPRequestHandler):
        """Tunnel each CONNECT to the local origin."""

        def do_CONNECT(self) -> None:
            """Accept the tunnel, then serve the origin over TLS inside it."""
            self.send_response(200, "Connection established")
            self.end_headers()
            self.wfile.flush()
            with context.wrap_socket(self.connection, server_side=True) as tunnel:
                Origin(tunnel, self.client_address, self.server)

        def log_message(self, format: str, *args: object) -> None:
            """Keep the proxy's request lines out of the test output.

            Parameters
            ----------
            format : str
                The message format the base class passes.
            *args : object
                Its arguments.
            """

    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    worker.start()
    proxy = f"http://127.0.0.1:{server.server_port}"
    environment = {
        **os.environ,
        "HTTPS_PROXY": proxy,
        "https_proxy": proxy,
        "NO_PROXY": "",
        "no_proxy": "",
        "SSL_CERT_FILE": str(certificate),
    }
    try:
        yield environment, requests
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


@pytest.mark.parametrize(
    ("answer", "causes"),
    [
        # Python 3.13 and later raise the reset; 3.12's TLS layer reads it as the end of
        # the stream, which the size check turns into ConnectionError. A write on a connection
        # that is already reset is answered with a broken pipe.
        ("reset", ("ConnectionResetError", "ConnectionError", "BrokenPipeError")),
        ("cut", ("ConnectionError",)),
    ],
)
def test_a_body_that_breaks_off_is_retried_with_its_waits(
    tmp_path: Path, answer: str, causes: tuple[str, ...]
) -> None:
    """A body reset or cut short is retried four times with growing waits, then final.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the certificate.
    answer : str
        How the body breaks off.
    causes : tuple[str, ...]
        The transport errors the installer may report.
    """
    with ubuntu_origin(tmp_path, answer) as (environment, requests):
        completed, elapsed = _download_through(environment)
    assert completed.returncode == 0, completed.stderr
    outcome, cause = completed.stdout.splitlines()[-1].split("|")
    assert outcome == "cannot retrieve pinned strace package"
    assert cause in causes, cause
    assert requests == Counter({"security.ubuntu.com": 5})
    assert completed.stderr.count(_RETRY_LINE) == 4
    # Waits of 2, 4, 8 and 16 seconds lie between the five attempts.
    assert elapsed >= 30.0


@pytest.mark.parametrize(("answer", "attempts"), [("503", 5), ("404", 1)])
def test_a_server_error_is_retried_and_a_client_error_is_final(
    tmp_path: Path, answer: str, attempts: int
) -> None:
    """A 503 gets five attempts; a 404 is refused after the first.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the certificate.
    answer : str
        The status the origin answers.
    attempts : int
        The attempts the installer must make.
    """
    with ubuntu_origin(tmp_path, answer) as (environment, requests):
        completed, _ = _download_through(environment)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "cannot retrieve pinned strace package|HTTPError"
    assert requests == Counter({"security.ubuntu.com": attempts})
    assert completed.stderr.count(_RETRY_LINE) == attempts - 1


@pytest.mark.parametrize(
    ("answer", "refusal"),
    [
        ("redirect", "strace package has an address outside its trusted hosts"),
        ("size", "strace package declared size does not match the pin"),
    ],
)
def test_a_redirect_or_a_wrong_size_is_final(tmp_path: Path, answer: str, refusal: str) -> None:
    """An origin that redirects elsewhere or declares another size is refused at once.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the certificate.
    answer : str
        How the origin misbehaves.
    refusal : str
        The installer's refusal.
    """
    with ubuntu_origin(tmp_path, answer) as (environment, requests):
        completed, _ = _download_through(environment)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == f"{refusal}|NoneType"
    assert requests == Counter({"security.ubuntu.com": 1})
    assert _RETRY_LINE not in completed.stderr


def test_the_module_entry_point_verifies_the_host() -> None:
    """Python -m tools.install_strace runs as a fresh process."""
    strace_executable()
    completed = subprocess.run(
        [sys.executable, "-m", "tools.install_strace", "--verify-installed"],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == f"verified installed strace {STRACE.version}"


def test_the_cli_documents_both_modes(capsys: pytest.CaptureFixture[str]) -> None:
    """The command requires exactly one of its two modes."""
    with pytest.raises(SystemExit) as shown:
        main(["--help"])
    assert shown.value.code == 0
    usage = capsys.readouterr().out
    assert "--destination-dir" in usage and "--verify-installed" in usage
    with pytest.raises(SystemExit) as refused:
        main([])
    assert refused.value.code == 2
