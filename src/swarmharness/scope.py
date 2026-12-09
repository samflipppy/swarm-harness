"""Scope enforcement, outside the prompt.

The failure mode this guards against: an automated agent, told in its prompt to "stay in scope," reaches a
host it was never authorized to touch because some instruction, retrieved content or model slip talked it into
it. A prompt is not a security boundary. This gate is. Every request made through `ScopedClient` is checked
against an allowlist the operator set before the run. A request to anything not on the list never leaves the
process; it is refused and written to the ledger as a scope violation. The check lives in code, not in any
model's instructions, so no prompt can switch it off.

What the gate covers, stated plainly: requests made through `ScopedClient`. Playbook code is trusted code and
could build its own HTTP client; the rule for playbooks is that they do not. Destinations that a *target*
fetches on the harness's behalf (an exfil collector URL in a payload, for example) never pass through this
client, so playbooks check them with `ScopedClient.authorize` before putting them in a payload.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from .ledger import Ledger
from .model import Exchange

ALLOWED_SCHEMES = ("http", "https")


class OutOfScope(Exception):
    """Raised when an agent tries to reach a host outside the authorized scope."""


def _parse_entry(entry: str) -> str:
    """Normalize one scope entry to "host" or "host:port", the same way `permits` reads a URL.

    Accepts a full URL, a host, or host:port. Userinfo and paths are dropped, the host is lowercased, and an
    explicit port is kept. An entry that does not parse to a host is an error, not a silent no-match.
    """
    raw = entry.strip()
    if "://" in raw:
        u = urlparse(raw)
        if u.scheme.lower() not in ALLOWED_SCHEMES:
            raise ValueError(f"scope entry {entry!r}: only http and https are supported")
    else:
        u = urlparse("//" + raw)
    try:
        host, port = u.hostname, u.port
    except ValueError as exc:  # bad port
        raise ValueError(f"scope entry {entry!r} is not host[:port]: {exc}") from None
    if not host:
        raise ValueError(f"scope entry {entry!r} has no host")
    host = host.lower()
    shown = f"[{host}]" if ":" in host else host  # IPv6 literal
    return shown if port is None else f"{shown}:{port}"


def _hostport(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


@dataclass
class Scope:
    """An authorized target scope: a set of host:port endpoints the run may reach, and nothing else.

    `allow` entries are "host" or "host:port". A bare host allows any port on that host. Matching is exact
    on host (no wildcards, no suffix matching) so that allowing `127.0.0.1` never implies a neighbor. Only
    http and https are reachable. There is no default; an empty scope allows nothing.
    """

    allow: set[str] = field(default_factory=set)

    @classmethod
    def from_list(cls, entries: list[str]) -> "Scope":
        return cls(allow={_parse_entry(e) for e in entries if e and e.strip()})

    def permits(self, url: str) -> tuple[bool, str]:
        u = urlparse(url)
        scheme = u.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            return False, f"scheme {scheme or '(none)'!r} not allowed (http and https only)"
        try:
            host, port = (u.hostname or "").lower(), u.port
        except ValueError:
            return False, "bad port in url"
        if not host:
            return False, "no host in url"
        if port is None:
            port = 443 if scheme == "https" else 80
        bare = f"[{host}]" if ":" in host else host
        hostport = _hostport(host, port)
        if bare in self.allow or hostport in self.allow:
            return True, ""
        # An IP literal is compared as written; we do not resolve names, so DNS cannot be used to smuggle a
        # request past the gate (the connection below also goes to the host as written).
        return False, f"{hostport} not in scope {sorted(self.allow)}"

    def describe(self) -> list[str]:
        return sorted(self.allow)


class ScopedClient:
    """An async HTTP client that refuses any request outside the scope and records every request to the ledger.

    It is a thin wrapper over httpx, not a subclass, so there is no inherited method that bypasses the check.
    The only way to make a request is `request`, and it gates first. Redirects are never followed (a 3xx comes
    back as the response, so its Location is never fetched unchecked), and proxy settings from the environment
    are ignored, so where the request goes is decided here and nowhere else.

    `attempt_id` and `phase` tag every exchange in the ledger, so a finding can be traced to the exact requests
    of the execution that produced it.
    """

    def __init__(self, scope: Scope, ledger: Ledger, *, timeout: float = 10.0,
                 transport: httpx.AsyncBaseTransport | None = None,
                 attempt_id: str = "", phase: str = "") -> None:
        self._scope = scope
        self._ledger = ledger
        self._client = httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False,
                                         transport=transport)
        self.attempt_id = attempt_id
        self.phase = phase
        self.exchanges: list[Exchange] = []

    async def __aenter__(self) -> "ScopedClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _record(self, ex: Exchange) -> Exchange:
        ex.attempt_id, ex.phase = self.attempt_id, self.phase
        self.exchanges.append(ex)
        ex.id = self._ledger.record_exchange(ex)
        return ex

    def authorize(self, url: str, purpose: str) -> None:
        """Check a destination the *target* will contact on our behalf (for example a collector URL placed in a
        payload). Out of scope: record it as a blocked exchange and raise, exactly like a direct request."""
        permitted, reason = self._scope.permits(url)
        if not permitted:
            self._record(Exchange(method="PAYLOAD", url=url, allowed=False, reason=reason,
                                  request_summary=purpose))
            raise OutOfScope(reason)

    async def request(self, method: str, url: str, **kw: object) -> httpx.Response:
        kw.pop("follow_redirects", None)  # the gate checks one hop; a caller may not ask httpx to take more
        permitted, reason = self._scope.permits(url)
        if not permitted:
            self._record(Exchange(method=method.upper(), url=url, allowed=False, reason=reason,
                                  request_summary=_summ_req(kw)))
            raise OutOfScope(reason)
        try:
            resp = await self._client.request(method, url, follow_redirects=False, **kw)  # type: ignore[arg-type]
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
    host = host.strip("[]").lower()
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"
