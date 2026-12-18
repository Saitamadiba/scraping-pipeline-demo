"""The crawl loop: claim tasks, fetch by the right route, classify, parse, validate, store.

Per-source circuit breaker: when blocks or invalid pages pass a threshold, the source is
paused (cool-down doubles each time it trips) and an alert is raised, so a blocked or changed
source stops costing requests and never writes bad rows, while the other sources keep going.
"""
from __future__ import annotations

import asyncio
import random
import time
from collections import deque
from dataclasses import dataclass, field

import httpx

from . import detect as D
import hashlib
import re
from urllib.parse import urlsplit

from .linkguard import LinkGuard, registrable
from .fetch import USER_AGENT, BrowserFetcher, HttpFetcher, Politeness
from .sources import Parsed, Source
from .store import Store, Task

MAX_ATTEMPTS = 6


@dataclass
class Breaker:
    window: deque = field(default_factory=lambda: deque(maxlen=40))
    min_samples: int = 10
    threshold: float = 0.5
    cooldown_s: float = 30.0
    paused_until: float = 0.0
    trips: int = 0
    half_open: bool = False        # after a pause: only PROBES requests until one succeeds
    PROBES = 2

    def _trip(self) -> bool:
        self.trips += 1
        self.paused_until = time.time() + self.cooldown_s * 2 ** (self.trips - 1)
        self.window.clear()
        self.half_open = True
        return True

    def record(self, outcome: str) -> bool:
        """Record an outcome; returns True if the breaker just tripped."""
        if outcome not in (D.OK, D.BLOCKED, D.SOFT_BLOCK):
            return False
        if self.open:              # results of requests already in flight when it tripped
            return False
        bad = outcome in D.BREAKER_BAD
        if self.half_open:
            if bad:
                return self._trip()        # probe failed: pause again, twice as long
            self.half_open = False         # probe passed: source healthy again
            self.trips = 0
        self.window.append(bad)
        if len(self.window) >= self.min_samples and sum(self.window) / len(self.window) >= self.threshold:
            return self._trip()
        return False

    def allowance(self, free: int) -> int:
        return min(free, self.PROBES) if self.half_open else free

    @property
    def open(self) -> bool:
        return time.time() < self.paused_until


@dataclass
class SourceState:
    src: Source
    route: str
    client: httpx.AsyncClient
    breaker: Breaker
    logins: int = 0


class Engine:
    def __init__(self, store: Store, sources: list[Source], concurrency: int = 16,
                 default_rate: float = 2.0, obey_robots: bool = True, breaker_cooldown_s: float = 30.0,
                 block_retry_s: float = 15.0, verbose: bool = True, guard: LinkGuard | None = None):
        self.store, self.concurrency, self.verbose = store, concurrency, verbose
        self.block_retry_s = block_retry_s          # wait before retrying a blocked/invalid page
        self.polite = Politeness(default_rate, obey_robots)
        limits = httpx.Limits(max_connections=concurrency * 2, max_keepalive_connections=concurrency * 2)
        mk = lambda: httpx.AsyncClient(headers={"User-Agent": USER_AGENT}, timeout=20,
                                       follow_redirects=True, limits=limits)
        self.shared = mk()
        self.guard = guard if guard is not None else LinkGuard()
        self.link_stats = {"checked": 0, "allow": 0, "block": 0, "quarantine": 0, "off_scope": 0}
        self.scope: dict[str, set[str]] = {}
        self._refused: dict[tuple[str, str], int] = {}   # repeat sightings, flushed at the end
        self.state: dict[str, SourceState] = {}
        for s in sources:
            from urllib.parse import urlsplit
            self.polite.set_rate(urlsplit(s.seeds[0]).netloc, s.host_rate)
            client = mk() if s.login else self.shared        # own cookie jar per logged-in source
            route = "http" if s.route == "auto" else s.route
            self.state[s.name] = SourceState(s, route, client, Breaker(cooldown_s=breaker_cooldown_s))
            self.scope[s.name] = {registrable(urlsplit(u).hostname or "") for u in s.seeds}
            self.admit(s.name, s.seeds, follow=False)
        self.http = HttpFetcher(self.shared, self.polite, self.guard)
        self.browser = BrowserFetcher(self.polite)

    def log(self, msg: str) -> None:
        if self.verbose:
            print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)

    def alert(self, source: str, level: str, msg: str) -> None:
        self.store.alert(source, level, msg)
        self.log(f"[{level.upper()}] {source}: {msg}")

    # ---- link admission: guard first, then scope, then the source's follow pattern ---------
    def admit(self, source: str, urls, follow: bool = True) -> int:
        ok, pat = [], self.state[source].src.follow
        for u in dict.fromkeys(urls):
            self.link_stats["checked"] += 1
            k = (source, u)
            if k in self._refused:                          # already judged: count, do not re-check
                self._refused[k] += 1
                self.link_stats["repeat_refused"] = self.link_stats.get("repeat_refused", 0) + 1
                continue
            v = self.guard.check_url(u)
            self.link_stats[v.verdict] += 1
            if not v.ok:
                self._refused[k] = 0
                self.store.quarantine(source, u, "link", v.verdict, v.score, v.reasons)
                self.log(f"[GUARD] {source}: refused link {u[:90]} -> {v.reasons[0]}")
                continue
            if follow and registrable(urlsplit(u).hostname or "") not in self.scope[source]:
                self.link_stats["off_scope"] += 1           # foreign site: not ours to crawl
                continue
            if follow and pat and not re.search(pat, u):
                continue
            ok.append(u)
        return self.store.enqueue(source, ok) if ok else 0

    def _refuse(self, t: Task, st: SourceState, stage: str, v, resp=None, sha=None) -> None:
        self.store.quarantine(t.source, t.url, stage, v.verdict, v.score, v.reasons, sha)
        self.store.log_fetch(t.source, t.url, st.route, "quarantined", resp.status if resp else None,
                             resp.ms if resp else 0)
        self.store.complete(t.id, "quarantined")
        self.alert(t.source, "warn", f"{stage} check {v.verdict.upper()}: {t.url[:90]} -> {'; '.join(v.reasons)}")

    # ---- one task ----------------------------------------------------------------------
    async def fetch(self, st: SourceState, url: str):
        if st.route == "browser":
            return await self.browser.get(url, st.src.wait_selector)
        if st.client is self.shared:
            return await self.http.get(url)
        return await HttpFetcher(st.client, self.polite, self.guard).get(url)

    async def run_task(self, t: Task) -> None:
        try:
            await self._run_task(t)
        except Exception as e:                       # a parser bug must not lose the task
            self.store.retry(t.id, 30.0, "error", MAX_ATTEMPTS)
            self.store.log_fetch(t.source, t.url, self.state[t.source].route, "error", None, 0)
            self.alert(t.source, "error", f"unhandled {type(e).__name__}: {e} on {t.url}")

    async def _run_task(self, t: Task) -> None:
        st = self.state[t.source]
        if st.breaker.open:
            self.store.release(t.id, st.breaker.paused_until - time.time())
            return
        if not await self.polite.allowed(self.shared, t.url):
            self.store.log_fetch(t.source, t.url, st.route, D.ROBOTS, None, 0)
            self.store.complete(t.id, D.ROBOTS)
            return
        dv = await self.guard.check_resolved(t.url, asyncio.get_running_loop())
        if not dv.ok:
            self._refuse(t, st, "dns", dv)
            return
        if st.src.login and st.logins == 0:
            await self._login(st)

        resp = await self.fetch(st, t.url)
        if st.src.route == "api":
            resp.route = "api"
        if resp.refused is not None:
            self._refuse(t, st, "redirect", resp.refused, resp)
            return
        lim = self.polite.limiter(t.url)
        outcome = D.classify_status(resp.status, resp.text, resp.headers)
        parsed: Parsed | None = None
        if outcome is None:
            cv = self.guard.check_content(t.url, resp.content or resp.text, resp.headers.get("content-type", ""))
            if not cv.ok:          # never parsed, no items stored, no links followed
                self._refuse(t, st, "content", cv, resp,
                             hashlib.sha256(resp.content or resp.text.encode()).hexdigest())
                return
            parsed = st.src.parse(resp.text, t.url)
            if parsed.invalid:
                # Route escalation: an HTML shell with scripts and no data needs a browser.
                if (st.src.route == "auto" and st.route == "http" and not parsed.items
                        and "<script" in resp.text):
                    st.route = "browser"
                    self.alert(t.source, "info", "no data in raw HTML, page is built by JavaScript: "
                                                 "switching this source to the browser route")
                    self.store.log_fetch(t.source, t.url, "http", D.SOFT_BLOCK, resp.status, resp.ms)
                    self.store.release(t.id, 0)
                    return
                # Session expiry: log in again once and retry, instead of storing nothing.
                if parsed.invalid.startswith("session expired") and st.logins < 3:
                    self.alert(t.source, "warn", parsed.invalid)
                    await self._login(st)
                    self.store.log_fetch(t.source, t.url, resp.route, D.SOFT_BLOCK, resp.status, resp.ms)
                    self.store.release(t.id, 0)
                    return
                outcome = D.SOFT_BLOCK
            else:
                outcome = D.OK

        n_new = 0
        if outcome == D.OK:
            lim.on_success()
            new, changed, dup = self.store.upsert_items(t.source, parsed.items)
            n_new = new
            if parsed.links:
                self.admit(t.source, parsed.links)
            self.store.complete(t.id, D.OK)
        elif outcome == D.NOT_FOUND:
            self.store.complete(t.id, outcome)
        else:
            if outcome == D.RATE_LIMITED:
                lim.on_rate_limited()
                delay = D.retry_after_seconds(resp.headers, 2.0 * t.attempts)
            elif outcome in (D.BLOCKED, D.SOFT_BLOCK):
                delay = self.block_retry_s * t.attempts
            else:
                delay = min(60.0, self.block_retry_s / 30 * 2 ** t.attempts)
            delay *= random.uniform(0.8, 1.2)                 # jitter: no synchronized retry waves
            if not self.store.retry(t.id, delay, outcome, MAX_ATTEMPTS):
                self.alert(t.source, "warn", f"gave up after {MAX_ATTEMPTS} attempts ({outcome}): {t.url}")
        self.store.log_fetch(t.source, t.url, resp.route, outcome, resp.status, resp.ms,
                             len(parsed.items) if parsed else 0, n_new)

        if st.breaker.record(outcome):
            why = parsed.invalid if (parsed and parsed.invalid) else outcome
            self.alert(t.source, "error",
                       f"circuit OPEN (trip {st.breaker.trips}): too many blocked/invalid pages, "
                       f"last reason: {why}; paused {st.breaker.paused_until - time.time():.0f}s, "
                       f"no rows written from bad pages")

    async def _login(self, st: SourceState) -> None:
        st.logins += 1
        await st.src.login(st.client)
        self.log(f"{st.src.name}: logged in (session #{st.logins})")

    # ---- main loop ---------------------------------------------------------------------
    async def run(self, max_seconds: float = 600, idle_exit: bool = True) -> None:
        rec = self.store.recover_expired_leases()
        if rec:
            self.log(f"recovered {rec} tasks whose worker died (expired leases)")
        t_end = time.time() + max_seconds
        running: set[asyncio.Task] = set()
        names = list(self.state)
        last_recover = time.time()
        while time.time() < t_end:
            if time.time() - last_recover > 30:
                self.store.recover_expired_leases()
                last_recover = time.time()
            free = self.concurrency - len(running)
            if free > 0:
                active = [n for n in names if not self.state[n].breaker.open]
                probing = {n for n in active if self.state[n].breaker.half_open}
                inflight = {}
                for r in running:
                    inflight[r.get_name()] = inflight.get(r.get_name(), 0) + 1
                claims = []
                for n in probing:
                    room = self.state[n].breaker.allowance(free) - inflight.get(n, 0)
                    if room > 0:
                        claims += self.store.claim([n], room)
                normal = [n for n in active if n not in probing]
                claims += self.store.claim(normal, max(0, free - len(claims)))
                for task in claims:
                    running.add(asyncio.create_task(self.run_task(task), name=task.source))
            if not running:
                if self.store.pending_count() == 0 and idle_exit:
                    break
                await asyncio.sleep(min(1.0, self.store.next_ready_in() or 0.2))
                continue
            done, running = await asyncio.wait(running, timeout=0.5, return_when=asyncio.FIRST_COMPLETED)
            for d in done:
                if d.exception():
                    self.log(f"worker error: {d.exception()!r}")
        for r in running:
            r.cancel()
        self.store.db.executemany(
            "UPDATE quarantine SET sightings=sightings+? WHERE source=? AND url=? AND stage='link'",
            [(n, s, u) for (s, u), n in self._refused.items() if n])
        await self.shared.aclose()
        for st in self.state.values():
            if st.client is not self.shared:
                await st.client.aclose()
