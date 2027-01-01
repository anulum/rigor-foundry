# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — bounded and retried download of one pinned release asset
"""Fetch one pinned release asset over HTTPS, and try again when the transfer fails.

The tool installers call this module, so it needs the standard library alone. It
bounds the bytes, and it connects to no other host than the asset's own. The caller
compares the digest, which decides whether the bytes are the pinned ones.
"""

from __future__ import annotations

import http.client
import io
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import IO, BinaryIO
from urllib.parse import urlparse

GITHUB_RELEASE_HOSTS = frozenset({"github.com", "release-assets.githubusercontent.com"})
"""The hosts that serve a release asset of a GitHub repository."""

# Gateway errors that ended hosted runs lasted about half a minute. The waits between
# five attempts add up to thirty seconds, and each such answer took ten seconds or more.
_ATTEMPTS = 5
_CHUNK_BYTES = 1024 * 1024
_REFUSAL_BYTES = 64 * 1024
_TOO_MANY_REQUESTS = 429


@dataclass(frozen=True)
class PinnedAsset:
    """One release asset and the limits of its download.

    Parameters
    ----------
    name : str
        The asset's name in messages, such as ``Trivy release archive``.
    url : str
        Its HTTPS address.
    size : int
        The most bytes it may have, or its exact size.
    hosts : frozenset[str]
        The hosts that may answer, also after a redirect.
    exact : bool
        Whether ``size`` is the exact size.
    timeout : float
        The seconds one network operation may take, and the longest wait that a server
        may ask for.
    pause : float
        The seconds before the second attempt. Every later wait is twice as long.
    headers : tuple[tuple[str, str], ...]
        Further request headers, which the asset's text form leaves out because they
        may hold a token. Every host of the asset receives them after a redirect.
    """

    name: str
    url: str
    size: int
    hosts: frozenset[str] = GITHUB_RELEASE_HOSTS
    exact: bool = False
    timeout: float = 30.0
    pause: float = 2.0
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)

    @property
    def waits(self) -> tuple[float, ...]:
        """The seconds between one attempt and the next, in their order."""
        return tuple(self.pause * 2**step for step in range(_ATTEMPTS - 1))


class RefusedRequest(RuntimeError):
    """The server answered with a client error that is final.

    Parameters
    ----------
    name : str
        The asset's name in messages.
    status : int
        The answer's HTTP status.
    body : bytes
        The first part of the answer's body.
    """

    def __init__(self, name: str, status: int, body: bytes) -> None:
        super().__init__(f"cannot retrieve pinned {name}")
        self.status = status
        self.body = body


class _TransferFailure(Exception):
    """One attempt failed and may be repeated; its cause says how it failed.

    Parameters
    ----------
    wait : float
        The seconds that the server asked to wait, or 0 without such a request.
    """

    def __init__(self, wait: float = 0.0) -> None:
        super().__init__()
        self.wait = wait


def _require_trusted(asset: PinnedAsset, url: str) -> None:
    """Refuse an address that is not HTTPS on one of the asset's hosts.

    Parameters
    ----------
    asset : PinnedAsset
        The asset that is fetched.
    url : str
        Its address, or the one that an answer points to.

    Raises
    ------
    RuntimeError
        The address has another scheme or another host.
    """
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in asset.hosts:
        raise RuntimeError(f"{asset.name} has an address outside its trusted hosts")


class _TrustedRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to the asset's own hosts.

    Parameters
    ----------
    asset : PinnedAsset
        The asset that is fetched.
    """

    def __init__(self, asset: PinnedAsset) -> None:
        self._asset = asset

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        """Return the next request, or refuse its address before a connection is made.

        Parameters
        ----------
        req : urllib.request.Request
            The request that was answered.
        fp : IO[bytes]
            The body of the answer.
        code : int
            The answer's status.
        msg : str
            The answer's reason.
        headers : http.client.HTTPMessage
            The answer's headers.
        newurl : str
            The address that the answer points to.

        Returns
        -------
        urllib.request.Request | None
            What the standard handler makes of the redirect.
        """
        _require_trusted(self._asset, newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _expected_size(asset: PinnedAsset, declared: str | None) -> int | None:
    """Return the size the body must reach, or refuse the declared one.

    Parameters
    ----------
    asset : PinnedAsset
        The asset that is fetched.
    declared : str | None
        The answer's ``Content-Length``.

    Returns
    -------
    int | None
        The exact size, or else the declared one, or ``None`` without either.

    Raises
    ------
    RuntimeError
        The declared size is not a number, too large or not the exact one.
    """
    if declared is None:
        return asset.size if asset.exact else None
    if not declared.isdecimal():
        raise RuntimeError(f"cannot retrieve pinned {asset.name}: its size is not a number")
    size = int(declared)
    if asset.exact and size != asset.size:
        raise RuntimeError(f"{asset.name} declared size does not match the pin")
    if size > asset.size:
        raise RuntimeError(f"{asset.name} exceeds its byte bound")
    return size


def _requested_wait(answer: urllib.error.HTTPError) -> float:
    """Return the seconds that an answer asks to wait before the next request.

    Parameters
    ----------
    answer : urllib.error.HTTPError
        The answer, whose ``Retry-After`` is a number of seconds or a date.

    Returns
    -------
    float
        The seconds, below 0 for a date in the past, and 0 without a readable header.
    """
    value = str(answer.headers.get("Retry-After", ""))
    if value.isdecimal():
        return float(value)
    try:
        moment = parsedate_to_datetime(value)
    except (ValueError, OverflowError):
        return 0.0
    return (moment.replace(tzinfo=moment.tzinfo or UTC) - datetime.now(UTC)).total_seconds()


def _refusal(asset: PinnedAsset, answer: urllib.error.HTTPError) -> RefusedRequest:
    """Return the refusal that an HTTP client error stands for.

    Parameters
    ----------
    asset : PinnedAsset
        The asset that is fetched.
    answer : urllib.error.HTTPError
        The answer.

    Returns
    -------
    RefusedRequest
        The refusal, with as much of the body as arrived.
    """
    try:
        with answer:
            body = answer.read(_REFUSAL_BYTES)
    except (OSError, http.client.HTTPException):
        body = b""
    return RefusedRequest(asset.name, answer.code, body)


def _transfer(asset: PinnedAsset) -> Iterator[bytes]:
    """Yield the asset's bytes from one attempt.

    Parameters
    ----------
    asset : PinnedAsset
        The asset to fetch.

    Yields
    ------
    bytes
        The next part of the body.

    Raises
    ------
    RuntimeError
        The server or the asset names an address or a size that the asset does not
        allow. A client error is the subclass :class:`RefusedRequest`.
    _TransferFailure
        The connection or the server failed, the body ended early, or the server asks
        for fewer requests.
    """
    _require_trusted(asset, asset.url)
    opener = urllib.request.build_opener(_TrustedRedirects(asset))
    opener.addheaders = [("User-Agent", "rigor-foundry-installer/1"), *asset.headers]
    try:
        with opener.open(asset.url, timeout=asset.timeout) as response:
            expected = _expected_size(asset, response.headers.get("Content-Length"))
            received = 0
            while chunk := response.read(min(_CHUNK_BYTES, asset.size + 1 - received)):
                received += len(chunk)
                if received > asset.size:
                    raise RuntimeError(f"{asset.name} exceeds its byte bound")
                yield chunk
        # Python 3.12 reads a reset inside TLS as the end of the stream, so an early end
        # is a failure of the transport and not a wrong size.
        if expected is not None and received < expected:
            raise ConnectionError(
                f"{asset.name} transfer ended after {received} of {expected} bytes"
            )
    except (OSError, http.client.HTTPException) as exc:
        if not isinstance(exc, urllib.error.HTTPError):
            raise _TransferFailure from exc
        wait = _requested_wait(exc)
        if exc.code < 500 and (exc.code != _TOO_MANY_REQUESTS or wait > asset.timeout):
            raise _refusal(asset, exc) from exc
        exc.close()  # the error is the answer itself and holds the connection
        raise _TransferFailure(min(wait, asset.timeout)) from exc


def download(asset: PinnedAsset, sink: BinaryIO) -> None:
    """Write the asset to an empty file, in at most five attempts.

    A connection that is refused, reset or timed out, a body that ends early, a server
    error and the status 429 are tried again, with one line on standard error for each.
    A longer wait that the server asks for replaces the asset's own, up to the asset's
    time limit. The status 429 with a request beyond that limit is final, as is every
    other client error, another host, a wrong size and a failure to write.

    Parameters
    ----------
    asset : PinnedAsset
        The asset to fetch.
    sink : BinaryIO
        A seekable file. Every attempt writes it anew from its start.

    Raises
    ------
    RuntimeError
        The asset cannot be fetched, or it breaks one of its limits.
    """
    attempt = 1
    while True:
        sink.seek(0)
        sink.truncate()
        try:
            for chunk in _transfer(asset):
                sink.write(chunk)
        except _TransferFailure as failure:
            if attempt == _ATTEMPTS:
                raise RuntimeError(f"cannot retrieve pinned {asset.name}") from failure.__cause__
            wait = max(asset.waits[attempt - 1], failure.wait)
        else:
            return
        print(
            f"retrying the download of the {asset.name} after a transport failure "
            f"({attempt} of {_ATTEMPTS})",
            file=sys.stderr,
        )
        time.sleep(wait)
        attempt += 1


def fetch(asset: PinnedAsset) -> bytes:
    """Return the asset's bytes, fetched as :func:`download` does.

    Parameters
    ----------
    asset : PinnedAsset
        The asset to fetch.

    Returns
    -------
    bytes
        The whole body, whose digest the caller still has to compare.
    """
    sink = io.BytesIO()
    download(asset, sink)
    return sink.getvalue()
