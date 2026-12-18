"""Two fetch routes behind one interface, plus politeness.

- HttpFetcher: plain HTTP (httpx) for APIs, JSON endpoints and server-rendered HTML.
  Cheapest route by far; use it whenever the data is in the response.
- BrowserFetcher: Lightpanda (headless, JavaScript-capable) for pages that build their
  content in the browser. ~2 s and a process per page, so it is the route of last resort.

Politeness is part of reliability: a per-host adaptive rate limiter (halves on 429, creeps
back up on success), robots.txt honoured, Retry-After honoured, an honest User-Agent.
This module deliberately has NO fingerprint spoofing, proxy rotation or CAPTCHA solving: a
source that blocks us is detected, paused and reported, and getting access is a business
decision (official API, licence, allow-listed bot, or a provider the client contracts).
"""
from __future__ import annotations

import asyncio
import shutil
import sys
import os
import time
import urllib.robotparser
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

USER_AGENT = "scraping-pipeline-demo/0.1 (portfolio demo; polite crawler)"


@dataclass
class Response:
    status: int | None
    text: str
    headers: dict
    ms: float
    route: str
    error: str | None = None
    content: bytes = b""
    final_url: str = ""
    refused: object = None        # a linkguard Verdict when a redirect hop was refused


@dataclass
class HostLimiter:
    """Adaptive token spacing per host (AIMD, like TCP congestion control)."""
    rate: float                      # requests per second currently allowed
    max_rate: float
    min_rate: float = 0.2
    _next: float = 0.0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            t = max(now, self._next)
            self._next = t + 1.0 / self.rate
        if t > now:
            await asyncio.sleep(t - now)

    def on_rate_limited(self) -> None:
        self.rate = max(self.min_rate, self.rate / 2)

    def on_success(self) -> None:
        self.rate = min(self.max_rate, self.rate * 1.02 + 0.01)


class Politeness:
    def __init__(self, default_rate: float, obey_robots: bool = True):
        self.default_rate = default_rate
        self.obey_robots = obey_robots
        self.limiters: dict[str, HostLimiter] = {}
        self.rates: dict[str, float] = {}
        self._robots: dict[str, urllib.robotparser.RobotFileParser | None] = {}

    def set_rate(self, host: str, rate: float) -> None:
        self.rates[host] = rate

    def limiter(self, url: str) -> HostLimiter:
        host = urlsplit(url).netloc
        if host not in self.limiters:
            r = self.rates.get(host, self.default_rate)
            self.limiters[host] = HostLimiter(rate=r, max_rate=r)
        return self.limiters[host]

    async def allowed(self, client: httpx.AsyncClient, url: str) -> bool:
        if not self.obey_robots:
            return True
        parts = urlsplit(url)
        base = f"{parts.scheme}://{parts.netloc}"
        if base not in self._robots:
            rp = urllib.robotparser.RobotFileParser()
            try:
                r = await client.get(base + "/robots.txt", timeout=10)
                if r.status_code == 200:
                    rp.parse(r.text.splitlines())
                    self._robots[base] = rp
                else:
                    self._robots[base] = None        # no robots.txt: everything allowed
            except httpx.HTTPError:
                self._robots[base] = None
        rp = self._robots[base]
        return True if rp is None else rp.can_fetch(USER_AGENT, url)


class HttpFetcher:
    """Redirects are followed by hand so the link guard can veto every hop
    (a harmless-looking URL that 302s to http://169.254.169.254/ is stopped there)."""
    route = "http"
    MAX_HOPS = 5

    def __init__(self, client: httpx.AsyncClient, polite: Politeness, guard=None):
        self.client, self.polite, self.guard = client, polite, guard

    async def get(self, url: str, **kw) -> Response:
        await self.polite.limiter(url).wait()
        t0 = time.perf_counter()
        cur = url
        try:
            for _ in range(self.MAX_HOPS + 1):
                r = await self.client.get(cur, follow_redirects=False, **kw)
                loc = r.headers.get("location")
                if not (r.is_redirect and loc):
                    break
                nxt = str(r.url.join(loc))
                if self.guard is not None:
                    v = self.guard.check_url(nxt)
                    if not v.ok:
                        resp = Response(None, "", {}, (time.perf_counter() - t0) * 1000, self.route,
                                        f"redirect to {nxt} refused", final_url=nxt)
                        resp.refused = v
                        return resp
                cur = nxt
            return Response(r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()},
                            (time.perf_counter() - t0) * 1000, self.route, content=r.content, final_url=cur)
        except httpx.HTTPError as e:
            return Response(None, "", {}, (time.perf_counter() - t0) * 1000, self.route, repr(e))


def lightpanda_binary() -> str | None:
    cand = os.path.join(os.path.dirname(sys.executable), "lightpanda")
    return cand if os.path.exists(cand) else shutil.which("lightpanda")


class BrowserFetcher:
    """Renders a page with Lightpanda and returns the final DOM as HTML."""
    route = "browser"

    def __init__(self, polite: Politeness, max_parallel: int = 4, wait_selector: str | None = None,
                 timeout_s: float = 30):
        self.bin = lightpanda_binary()
        self.polite, self.sem, self.timeout = polite, asyncio.Semaphore(max_parallel), timeout_s
        self.wait_selector = wait_selector

    async def get(self, url: str, wait_selector: str | None = None) -> Response:
        if not self.bin:
            return Response(None, "", {}, 0, self.route, "lightpanda not installed")
        await self.polite.limiter(url).wait()
        args = [self.bin, "fetch", "--dump", "html", "--log-level", "err", "--fail-on-http-error"]
        if self.polite.obey_robots:
            args.append("--obey-robots")
        sel = wait_selector or self.wait_selector
        if sel:
            args += ["--wait-selector", sel]
        args.append(url)
        async with self.sem:
            t0 = time.perf_counter()
            proc = await asyncio.create_subprocess_exec(
                *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                out, err = await asyncio.wait_for(proc.communicate(), self.timeout)
            except asyncio.TimeoutError:
                proc.kill()
                return Response(None, "", {}, (time.perf_counter() - t0) * 1000, self.route, "timeout")
            ms = (time.perf_counter() - t0) * 1000
        if proc.returncode != 0:
            msg = err.decode(errors="replace")[-300:]
            return Response(None, out.decode(errors="replace"), {}, ms, self.route, msg)
        return Response(200, out.decode(errors="replace"), {}, ms, self.route, content=out, final_url=url)
