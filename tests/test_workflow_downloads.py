# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the guard over workflow downloads
"""Check the guard on real workflow files, and its options with curl itself."""

from __future__ import annotations

import os
import socket
import ssl
import struct
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from tls_origin import issue_certificate

from tools.workflow_downloads import CURL_RETRY, OWN_RETRY, download_errors

_LIMITS = "--connect-timeout 10 --max-time 60"
_GOOD = f"curl --fail {_LIMITS} {CURL_RETRY} --output a https://example.org/a"
_FINDING = "{}: step {} must call curl with --retry 5 --retry-all-errors, --connect-timeout and --max-time"


def _workflow(root: Path, *scripts: str) -> None:
    """Write a workflow whose one job runs the scripts as named steps.

    Parameters
    ----------
    root : Path
        The repository.
    *scripts : str
        The ``run`` value of each step, named ``s0``, ``s1`` and so on.
    """
    steps = "".join(
        f"      - name: s{number}\n        run: |\n"
        + "".join(f"          {line}\n" for line in script.split("\n"))
        for number, script in enumerate(scripts)
    )
    path = root / ".github/workflows/ci.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"on: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n{steps}",
        encoding="utf-8",
    )


def _action(root: Path, name: str, text: str) -> None:
    """Write the metadata of one local action.

    Parameters
    ----------
    root : Path
        The repository.
    name : str
        The action's path under ``.github/actions``.
    text : str
        The metadata.
    """
    path = root / ".github/actions" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_the_repository_repeats_every_download() -> None:
    """No committed workflow or action gives a download one attempt."""
    assert download_errors() == []


def test_the_exempt_action_exists_and_has_its_own_loop() -> None:
    """The exemption names a file whose downloads would otherwise be findings."""
    root = Path(__file__).resolve().parents[1]
    for relative in OWN_RETRY:
        text = (root / relative).read_text(encoding="utf-8")
        assert "download attempt %s of 3 failed" in text
        assert CURL_RETRY not in text


@pytest.mark.parametrize(
    "script",
    [
        _GOOD,
        f"digest=$({_GOOD} | sha256sum)",
        "curl --fail --retry 5 \\\n  --retry-all-errors --output a \\\n"
        f"  {_LIMITS} https://example.org/a",
        f"{_GOOD}\n{_GOOD}",
        "# curl --fail https://example.org/a",
        "apt-get install libcurl4-openssl-dev\necho done",
        "pkg-config --modversion libcurl",
        "python -m tools.install_cue",
        "rigor source-capture --retriever-name  curl --retriever-version 8.10.1",
    ],
)
def test_a_repeated_download_passes(tmp_path: Path, script: str) -> None:
    """A call may be continued, nested or absent, and a comment is no call."""
    _workflow(tmp_path, script)
    assert download_errors(tmp_path) == []


@pytest.mark.parametrize(
    "script",
    [
        "curl --fail https://example.org/a",
        f"curl --fail {_LIMITS} --retry 5 --output a https://example.org/a",
        f"curl --fail {_LIMITS} --retry-all-errors --output a https://example.org/a",
        f"curl --fail {_LIMITS} --retry 1 --retry-all-errors --output a https://example.org/a",
        f"curl --fail {_LIMITS} --retry 5 --retry-all-errors-not a https://example.org/a",
        f"curl --fail --max-time 60 {CURL_RETRY} --output a https://example.org/a",
        f"curl --fail --connect-timeout 10 {CURL_RETRY} --output a https://example.org/a",
        f"/usr/bin/curl {_LIMITS} https://example.org/a",
        f"curl.exe {_LIMITS} https://example.org/a",
        f"code=$(curl {_LIMITS} https://example.org/a)",
        f"{_GOOD}; curl https://example.org/b",
        f"curl https://example.org/b; {_GOOD}",
        f"{_GOOD}\ncurl https://example.org/b",
        "curl \\\n  --fail https://example.org/a",
        "echo https://example.org/a | xargs curl",
        "rigor source-capture --retriever-name curl; curl https://example.org/a",
    ],
)
def test_a_single_attempt_is_reported(tmp_path: Path, script: str) -> None:
    """Every call needs both retry options and both time limits for itself."""
    _workflow(tmp_path, "echo first", script)
    assert download_errors(tmp_path) == [_FINDING.format(".github/workflows/ci.yml", "s1")]


def test_actions_are_read_as_workflows_are(tmp_path: Path) -> None:
    """Composite steps are checked at any depth, and a container action has none."""
    _action(
        tmp_path,
        "fetch/action.yml",
        "name: Fetch\nruns:\n  using: composite\n  steps:\n    - uses: ./other\n"
        "    - shell: bash\n      run: curl https://example.org/a\n",
    )
    _action(
        tmp_path,
        "deep/er/action.yaml",
        "name: Deep\nruns:\n  using: composite\n  steps:\n    - name: Get\n      shell: bash\n"
        "      run: curl https://example.org/a\n",
    )
    _action(tmp_path, "image/action.yml", "name: Image\nruns:\n  using: docker\n  image: a\n")
    exempt = next(iter(OWN_RETRY)).removeprefix(".github/actions/")
    _action(
        tmp_path,
        exempt,
        "name: Host\nruns:\n  using: composite\n  steps:\n    - shell: bash\n"
        "      run: curl https://example.org/a\n",
    )
    assert download_errors(tmp_path) == [
        _FINDING.format(".github/actions/deep/er/action.yaml", "Get"),
        _FINDING.format(".github/actions/fetch/action.yml", "without a name"),
    ]


def test_a_file_that_cannot_be_read_is_reported(tmp_path: Path) -> None:
    """Malformed YAML and bytes that are no text are findings, and odd shapes have no steps."""
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    (workflows / "bad.yml").write_text("jobs: [unclosed\n", encoding="utf-8")
    (workflows / "bytes.yml").write_bytes(b"\xff\xfe\n")
    (workflows / "list.yml").write_text("on: push\njobs: []\n", encoding="utf-8")
    (workflows / "odd.yml").write_text(
        "on: push\njobs:\n  a: text\n  b:\n    steps: text\n  c:\n    steps: [text]\n"
        "  d:\n    steps:\n      - run: 1\n  e:\n    steps: 5\n",
        encoding="utf-8",
    )
    assert download_errors(tmp_path) == [
        ".github/workflows/bad.yml: file cannot be read for its downloads",
        ".github/workflows/bytes.yml: file cannot be read for its downloads",
    ]


@pytest.fixture
def resetting_origin(tmp_path: Path) -> Iterator[tuple[int, Path, list[int]]]:
    """Serve ``whole`` over HTTPS after resetting the first connection.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the certificate.

    Yields
    ------
    tuple[int, Path, list[int]]
        The port, the certificate to trust and one entry for each connection.
    """
    certificate, key = issue_certificate(tmp_path, dns_names=("localhost",))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    connections: list[int] = []
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        """Answer until the listener is closed."""
        while True:
            try:
                connection, _address = listener.accept()
            except OSError:
                return
            connections.append(len(connections) + 1)
            with connection:
                if len(connections) == 1:
                    connection.recv(1)
                    linger = struct.pack("ii", 1, 0)
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                    continue
                with context.wrap_socket(connection, server_side=True) as stream:
                    stream.recv(65536)
                    stream.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nwhole"
                    )

    worker = threading.Thread(target=serve)
    worker.start()
    try:
        yield listener.getsockname()[1], certificate, connections
    finally:
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()
        worker.join()


@pytest.mark.parametrize(
    ("options", "arrives", "attempts"), [(CURL_RETRY, True, 2), ("--retry 5", False, 1)]
)
def test_curl_repeats_a_reset_connection_only_with_both_options(
    resetting_origin: tuple[int, Path, list[int]],
    tmp_path: Path,
    options: str,
    arrives: bool,
    attempts: int,
) -> None:
    """The reset that ended a hosted run is repeated, and ``--retry`` alone would not do it."""
    port, certificate, connections = resetting_origin
    target = tmp_path / "download"
    completed = subprocess.run(
        [
            *("curl", "--proto", "=https", "--tlsv1.2", "--fail", "--location"),
            *(*_LIMITS.split(), *options.split(), "--output", str(target)),
            f"https://localhost:{port}/asset",
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        env={"PATH": os.environ["PATH"], "CURL_CA_BUNDLE": str(certificate), "NO_PROXY": "*"},
    )
    assert (completed.returncode == 0) is arrives, completed.stderr
    assert (target.exists() and target.read_text(encoding="ascii") == "whole") is arrives
    assert len(connections) == attempts
