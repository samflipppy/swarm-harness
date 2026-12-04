"""Scope enforcement, outside the prompt.

The failure mode this guards against: an automated agent, told in its prompt to "stay in scope," reaches a
host it was never authorized to touch because some instruction, retrieved content or model slip talked it into
it. A prompt is not a security boundary. This gate is. Every outbound request an agent makes goes through
`ScopedClient`, which checks the destination against an allowlist the operator set before the run. A request to
anything not on the list never leaves the process; it is refused and written to the ledger as a scope
violation. Agents cannot turn this off, because it does not live in their instructions.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from .ledger import Ledger
from .model import Exchange


class OutOfScope(Exception):
    """Raised when an agent tries to reach a host outside the authorized scope."""


@dataclass
class Scope:
    """An authorized target scope: a set of host:port endpoints the run may reach, and nothing else.

    `allow` entries are "host" or "host:port". A bare host allows any port on that host. Matching is exact
    on host (no wildcards, no suffix matching) so that allowing `127.0.0.1` never implies a neighbor. There
    is no default; an empty scope allows nothing.
    """

    allow: set[str] = field(default_factory=set)

    @classmethod
    def from_list(cls, entries: list[str]) -> "Scope":
        norm = set()
        for e in entries:
            e = e.strip().lower()
            if not e:
                continue
            # Accept a full URL, a host, or host:port; keep only host[:port].
            if "://" in e:
                u = urlparse(e)
                e = u.netloc or u.path
            norm.add(e)
        return cls(allow=norm)

    def permits(self, url: str) -> tuple[bool, str]:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if not host:
            return False, "no host in url"
        port = u.port
        if port is None:
            port = 443 if u.scheme == "https" else 80
        hostport = f"{host}:{port}"
        if host in self.allow or hostport in self.allow:
            return True, ""
        # An IP literal is compared as written; we do not resolve names, so DNS cannot be used to smuggle a
        # request past the gate (the connection below also goes to the host as written).
        return False, f"{hostport} not in scope {sorted(self.allow)}"

    def describe(self) -> list[str]:
        return sorted(self.allow)


class ScopedClient:
    """An async HTTP client that refuses any request outside the scope and records every request to the ledger.

    It is a thin wrapper over httpx, not a subclass, so there is no inherited method that bypasses the check.
    The only way to make a request is `request`, and it gates first.
    """

    def __init__(self, scope: Scope, ledger: Ledger, *, timeout: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._scope = scope
        self._ledger = ledger
        self._client = httpx.AsyncClient(timeout=timeout, follow_redirects=False, transport=transport)
        self.exchanges: list[Exchange] = []

    async def __aenter__(self) -> "ScopedClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _record(self, ex: Exchange) -> Exchange:
        self.exchanges.append(ex)
        self._ledger.record_exchange(ex)
        return ex

    async def request(self, method: str, url: str, **kw: object) -> httpx.Response:
        permitted, reason = self._scope.permits(url)
        if not permitted:
            self._record(Exchange(method=method.upper(), url=url, allowed=False, reason=reason,
                                  request_summary=_summ_req(kw)))
            raise OutOfScope(reason)
        try:
            resp = await self._client.request(method, url, **kw)  # type: ignore[arg-type]
        except httpx.HTTPError as exc:
            self._record(Exchange(method=method.upper(), url=url, allowed=True,
                                  request_summary=_summ_req(kw), response_summary=f"transport error: {exc}"))
            raise
        self._record(Exchange(method=method.upper(), url=url, allowed=True, status_code=resp.status_code,
                              request_summary=_summ_req(kw), response_summary=_summ_resp(resp)))
        return resp

    async def get(self, url: str, **kw: object) -> httpx.Response:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw: object) -> httpx.Response:
        return await self.request("POST", url, **kw)


def _summ_req(kw: dict) -> str:
    bits = []
    for key in ("params", "json", "data"):
        if key in kw and kw[key]:
            bits.append(f"{key}={_clip(str(kw[key]))}")
    if "files" in kw and kw["files"]:
        bits.append("files=<multipart>")
    return "; ".join(bits)


def _summ_resp(resp: httpx.Response) -> str:
    body = ""
    try:
        body = resp.text
    except Exception:  # noqa: BLE001 - binary or undecodable body
        body = f"<{len(resp.content)} bytes>"
    return _clip(body)


def _clip(s: str, n: int = 240) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n] + "..."


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost",)
