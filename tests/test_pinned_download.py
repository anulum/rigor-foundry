# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — bounded and retried download against a real HTTPS server
"""Fetch assets from a local HTTPS server that answers as the hosts of releases may."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import itertools
import select
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from tls_origin import issue_certificate, serve_https

from tools.pinned_download import PinnedAsset, RefusedRequest, download, fetch

_BODY = bytes(range(256)) * 16
_RETRY_LINE = "retrying the download of the test asset after a transport failure"


@dataclass
class Origin:
    """A running server, the answers it still has to give and the requests it got, with times."""

    port: int
    answers: list[Callable[[BaseHTTPRequestHandler], None]] = field(default_factory=list)
    requests: list[str] = field(default_factory=list)
    arrivals: list[float] = field(default_factory=list)
    headers: list[dict[str, str]] = field(default_factory=list)

    def asset(
        self, *, size: int = len(_BODY), exact: bool = False, pause: float = 2.0
    ) -> PinnedAsset:
        """Return the asset under ``localhost``, the only host that may answer.

        Parameters
        ----------
        size : int
            The asset's bound or exact size.
        exact : bool
            Whether the size is exact.
        pause : float
            The seconds before the second attempt.

        Returns
        -------
        PinnedAsset
            The asset to fetch.
        """
        return PinnedAsset(
            "test asset",
            f"https://localhost:{self.port}/asset",
            size,
            hosts=frozenset({"localhost"}),
            exact=exact,
            timeout=HANG_GUARD_SECONDS,
            pause=pause,
        )


def _status(code: int, **headers: str) -> Callable[[BaseHTTPRequestHandler], None]:
    """Return an answer with a status, headers and no body.

    Parameters
    ----------
    code : int
        The HTTP status.
    **headers : str
        Header values, with ``_`` for ``-`` in their names.

    Returns
    -------
    Callable[[BaseHTTPRequestHandler], None]
        The answer.
    """

    def answer(handler: BaseHTTPRequestHandler) -> None:
        """Send the status and the headers.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        handler.send_response(code)
        for name, value in {"Content_Length": "0", **headers}.items():
            handler.send_header(name.replace("_", "-"), value)
        handler.end_headers()

    return answer


def _body(declared: str | None, sent: bytes) -> Callable[[BaseHTTPRequestHandler], None]:
    """Return an answer that declares one size and sends the given bytes.

    Parameters
    ----------
    declared : str | None
        The ``Content-Length``, or ``None`` to leave it out.
    sent : bytes
        The bytes of the body, after which the connection closes.

    Returns
    -------
    Callable[[BaseHTTPRequestHandler], None]
        The answer.
    """

    def answer(handler: BaseHTTPRequestHandler) -> None:
        """Send the head and the bytes, then close.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        handler.send_response(200)
        if declared is not None:
            handler.send_header("Content-Length", declared)
        handler.end_headers()
        handler.wfile.write(sent)

    return answer


def _reset(handler: BaseHTTPRequestHandler) -> None:
    """Start the body, then reset the connection.

    Parameters
    ----------
    handler : BaseHTTPRequestHandler
        The request's handler.
    """
    _body(str(len(_BODY)), _BODY[:100])(handler)
    handler.wfile.flush()
    # A reset that arrives before the client reads the head would discard it on Linux.
    time.sleep(0.3)
    handler.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def _garbled(handler: BaseHTTPRequestHandler) -> None:
    """Answer with a line that is no HTTP status.

    Parameters
    ----------
    handler : BaseHTTPRequestHandler
        The request's handler.
    """
    handler.wfile.write(b"no status line\r\n\r\n")


_WHOLE = _body(str(len(_BODY)), _BODY)


def _late(handler: BaseHTTPRequestHandler) -> None:
    """Give the whole body once the client hangs up, or after twenty seconds.

    Parameters
    ----------
    handler : BaseHTTPRequestHandler
        The request's handler.
    """
    select.select([handler.connection], [], [], 20.0)
    with contextlib.suppress(OSError):
        _WHOLE(handler)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Return a certificate and its key for ``localhost`` and ``127.0.0.1``.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Source of the owned directory.

    Returns
    -------
    tuple[Path, Path]
        The certificate and the key.
    """
    return issue_certificate(
        tmp_path_factory.mktemp("tls"), dns_names=("localhost",), ip_addresses=("127.0.0.1",)
    )


@pytest.fixture
def origin(certificate: tuple[Path, Path]) -> Iterator[Origin]:
    """Run an HTTPS server that this process trusts, through its environment, until the end.

    Parameters
    ----------
    certificate : tuple[Path, Path]
        The server's certificate and key.

    Yields
    ------
    Origin
        The server's port, its answers and its requests.
    """
    state = Origin(0)

    def respond(handler: BaseHTTPRequestHandler) -> None:
        """Record the request and give the next answer.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        state.arrivals.append(time.monotonic())
        state.requests.append(handler.path)
        state.headers.append(dict(handler.headers.items()))
        state.answers.pop(0)(handler)

    with serve_https(certificate, respond) as state.port:
        yield state


@pytest.mark.parametrize("exact", [False, True])
@pytest.mark.parametrize("declared", [str(len(_BODY)), None])
def test_a_whole_body_is_fetched_once(
    origin: Origin, capsys: pytest.CaptureFixture[str], declared: str | None, exact: bool
) -> None:
    """A body of the largest size arrives with one request and without a message."""
    origin.answers = [_body(declared, _BODY)]
    assert fetch(origin.asset(exact=exact)) == _BODY
    assert origin.requests == ["/asset"]
    assert capsys.readouterr().err == ""


def test_further_headers_are_sent_after_a_redirect_too_and_never_shown(origin: Origin) -> None:
    """An asset's own headers reach its hosts, and its text form leaves them out."""
    asset = dataclasses.replace(origin.asset(), headers=(("Authorization", "Bearer hidden"),))
    origin.answers = [_status(302, Location=f"https://localhost:{origin.port}/moved"), _WHOLE]
    assert fetch(asset) == _BODY
    assert [sent["Authorization"] for sent in origin.headers] == ["Bearer hidden"] * 2
    assert "hidden" not in repr(asset) and "headers" not in repr(asset)


def test_a_client_error_carries_its_status_and_the_start_of_its_body(origin: Origin) -> None:
    """The caller learns why the server refused; a body that does not arrive is empty."""

    def refuse(handler: BaseHTTPRequestHandler) -> None:
        """Refuse with a body that is longer than the part kept.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        handler.send_response(403)
        handler.end_headers()
        handler.wfile.write(b"why" * 30_000)

    def refuse_and_stall(handler: BaseHTTPRequestHandler) -> None:
        """Send the head of a refusal, then nothing until the client hangs up.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        handler.send_response(404)
        handler.send_header("Content-Length", "100")
        handler.end_headers()
        select.select([handler.connection], [], [], 20.0)

    origin.answers = [refuse, refuse_and_stall]
    refusals = []
    for _attempt in range(2):
        with pytest.raises(RefusedRequest) as refusal:
            fetch(dataclasses.replace(origin.asset(), timeout=4.0))
        refusals.append((refusal.value.status, refusal.value.body))
    assert refusals == [(403, (b"why" * 30_000)[: 64 * 1024]), (404, b"")]


def test_a_shorter_body_is_whole_when_the_size_is_a_bound(origin: Origin) -> None:
    """A bound lets a smaller asset pass, whether its size is declared or not."""
    origin.answers = [_body("3", b"abc"), _body(None, b"abc")]
    assert [fetch(origin.asset()), fetch(origin.asset())] == [b"abc", b"abc"]


@pytest.mark.parametrize(
    "failure",
    [_reset, _body(str(len(_BODY)), _BODY[:100]), _status(503), _status(429), _garbled],
    ids=["reset", "cut", "503", "429", "garbled"],
)
def test_a_failed_transfer_is_tried_again_from_the_start(
    origin: Origin, capsys: pytest.CaptureFixture[str], failure: Callable[..., None]
) -> None:
    """The second attempt replaces the bytes of the first, and one line says so."""
    origin.answers = [failure, _WHOLE]
    sink = io.BytesIO(b"older and longer content" * 1000)
    started = time.monotonic()
    download(origin.asset(exact=True), sink)
    assert sink.getvalue() == _BODY
    assert origin.requests == ["/asset"] * 2
    assert capsys.readouterr().err == f"{_RETRY_LINE} (1 of 5)\n"
    assert time.monotonic() - started >= 2.0


@pytest.mark.parametrize("code", [429, 503])
@pytest.mark.parametrize("form", ["seconds", "date", "date without a zone"])
def test_the_wait_that_a_server_asks_for_is_kept(origin: Origin, code: int, form: str) -> None:
    """A number of seconds and both forms of a date replace a shorter wait of the asset."""

    def busy(handler: BaseHTTPRequestHandler) -> None:
        """Ask for a wait of two seconds or a little more.

        Parameters
        ----------
        handler : BaseHTTPRequestHandler
            The request's handler.
        """
        moment = datetime.now(UTC) + timedelta(seconds=3)
        asked = {
            "seconds": "2",
            "date": format_datetime(moment, usegmt=True),
            "date without a zone": format_datetime(moment.replace(tzinfo=None)),
        }
        _status(code, Retry_After=asked[form])(handler)

    origin.answers = [busy, _WHOLE]
    assert fetch(origin.asset(pause=0.1)) == _BODY
    first, second = origin.arrivals
    assert 1.5 <= second - first < HANG_GUARD_SECONDS


@pytest.mark.parametrize(
    "value",
    ["", "soon", "-5", "1.5", "Thu, 01 Jan 2026 00:00:00 GMT", f"1 Jan {'9' * 20} 00:00:00 GMT"],
)
def test_an_unreadable_or_past_wait_leaves_that_of_the_asset(origin: Origin, value: str) -> None:
    """The second attempt follows after the asset's own wait."""
    origin.answers = [_status(429, Retry_After=value), _WHOLE]
    assert fetch(origin.asset(pause=1.0)) == _BODY
    first, second = origin.arrivals
    assert second - first >= 1.0


def test_a_request_to_wait_beyond_the_time_limit(origin: Origin) -> None:
    """It ends the download with status 429; a server error is tried again at the limit."""
    asset = dataclasses.replace(origin.asset(pause=0.1), timeout=4.0)
    origin.answers = [_status(429, Retry_After="5"), _WHOLE]
    with pytest.raises(RefusedRequest) as refusal:
        fetch(asset)
    assert (refusal.value.status, len(origin.requests)) == (429, 1)
    for answer in (_status(429, Retry_After="4"), _status(503, Retry_After="100000")):
        origin.answers = [answer, _WHOLE]
        origin.arrivals.clear()
        assert fetch(asset) == _BODY
        first, second = origin.arrivals
        assert 4.0 <= second - first < 100_000


def test_a_silent_server_is_left_after_the_time_limit(
    origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """The asset's own limit ends an attempt that gets no answer, and the next one starts."""
    origin.answers = [_late, _WHOLE]
    assert fetch(dataclasses.replace(origin.asset(pause=0.1), timeout=4.0)) == _BODY
    assert origin.requests == ["/asset"] * 2
    assert capsys.readouterr().err == f"{_RETRY_LINE} (1 of 5)\n"


def test_each_wait_is_twice_as_long_as_the_one_before_it(origin: Origin) -> None:
    """The four waits of an installer outlast a gateway error of half a minute."""
    release = PinnedAsset("test asset", origin.asset().url, 1)
    assert release.waits == (2.0, 4.0, 8.0, 16.0)
    assert origin.asset(pause=0.5).waits == (0.5, 1.0, 2.0, 4.0)


def test_the_fifth_failure_is_final_and_names_its_cause(
    origin: Origin, capsys: pytest.CaptureFixture[str]
) -> None:
    """Five attempts are made, and every wait between them is kept."""
    origin.answers = [_body(None, _BODY[:100])] * 6
    asset = origin.asset(exact=True, pause=0.1)
    with pytest.raises(RuntimeError, match=r"^cannot retrieve pinned test asset$") as refusal:
        fetch(asset)
    gaps = [later - earlier for earlier, later in itertools.pairwise(origin.arrivals)]
    assert all(gap >= wait for gap, wait in zip(gaps, asset.waits, strict=True))
    assert str(refusal.value.__cause__) == (
        f"test asset transfer ended after 100 of {len(_BODY)} bytes"
    )
    assert len(origin.requests) == 5
    assert capsys.readouterr().err == "".join(
        f"{_RETRY_LINE} ({attempt} of 5)\n" for attempt in range(1, 5)
    )


@pytest.mark.parametrize(
    ("answer", "exact", "message"),
    [
        (_status(404), False, "cannot retrieve pinned test asset"),
        (_status(499), False, "cannot retrieve pinned test asset"),
        (_body("5000", b""), False, "test asset exceeds its byte bound"),
        (_body(None, _BODY + b"x"), False, "test asset exceeds its byte bound"),
        (_body(None, _BODY + b"x"), True, "test asset exceeds its byte bound"),
        (_body("5000", b""), True, "test asset declared size does not match the pin"),
        (_body("5", b"short"), True, "test asset declared size does not match the pin"),
        (_body("-1", b""), False, "cannot retrieve pinned test asset: its size is not a number"),
        (
            _body("\u00b2", b""),
            False,
            "cannot retrieve pinned test asset: its size is not a number",
        ),
        (_body("size", b""), True, "cannot retrieve pinned test asset: its size is not a number"),
    ],
)
def test_a_refusal_is_final(
    origin: Origin,
    capsys: pytest.CaptureFixture[str],
    answer: Callable[..., None],
    exact: bool,
    message: str,
) -> None:
    """A client error and a wrong size are refused at the first attempt."""
    origin.answers = [answer, _WHOLE]
    with pytest.raises(RuntimeError) as refusal:
        fetch(origin.asset(exact=exact))
    assert str(refusal.value) == message
    assert len(origin.requests) == 1
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("target", ["https://127.0.0.1:{}/other", "http://localhost:{}/other"])
def test_a_redirect_elsewhere_is_refused_before_it_is_followed(
    origin: Origin, target: str
) -> None:
    """A redirect to another host, or to plain HTTP on the trusted one, is never requested."""
    origin.answers = [_status(302, Location=target.format(origin.port)), _WHOLE, _WHOLE]
    with pytest.raises(
        RuntimeError, match=r"^test asset has an address outside its trusted hosts$"
    ):
        fetch(origin.asset())
    assert origin.requests == ["/asset"]


def test_a_redirect_within_the_trusted_hosts_is_followed(origin: Origin) -> None:
    """A release address points to the host that stores the bytes."""
    origin.answers = [_status(302, Location=f"https://localhost:{origin.port}/stored"), _WHOLE]
    assert fetch(origin.asset(exact=True)) == _BODY
    assert origin.requests == ["/asset", "/stored"]


@pytest.mark.parametrize("url", ["https://127.0.0.1:{}/asset", "http://localhost:{}/asset"])
def test_an_asset_with_a_foreign_address_is_never_requested(origin: Origin, url: str) -> None:
    """The first address obeys the same rule as a redirect."""
    asset = dataclasses.replace(origin.asset(), url=url.format(origin.port))
    with pytest.raises(RuntimeError, match=r"has an address outside its trusted hosts$"):
        fetch(asset)
    assert origin.requests == []


_WRITE_LIMITED = """
import errno, os, resource, signal, sys
from tools.pinned_download import PinnedAsset, download
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (1000, 1000))
asset = PinnedAsset("test asset", sys.argv[1], 1 << 20, hosts=frozenset({"localhost"}))
sink = open(sys.argv[2], "wb")
try:
    download(asset, sink)
except OSError as exc:
    print(errno.errorcode[exc.errno], flush=True)
os._exit(0)
"""


def test_a_failure_to_write_is_not_a_failure_of_the_transport(
    origin: Origin, certificate: tuple[Path, Path], tmp_path: Path
) -> None:
    """A full file ends the download at once, as the error that the system reports."""
    origin.answers = [_body(None, _BODY * 64)] * 2
    completed = subprocess.run(
        [sys.executable, "-c", _WRITE_LIMITED, origin.asset().url, str(tmp_path / "asset")],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
        cwd=Path(__file__).resolve().parents[1],
        env={"PATH": "/usr/bin:/bin", "SSL_CERT_FILE": str(certificate[0])},
    )
    assert completed.stderr == ""
    assert completed.stdout == "EFBIG\n"
    assert len(origin.requests) == 1
