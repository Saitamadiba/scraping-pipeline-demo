import asyncio
import time

import pytest

from scrapedemo import detect as D
from scrapedemo.engine import Breaker, Engine
from scrapedemo.fakesite import CHALLENGE, FakeSite, Faults
from scrapedemo.linkguard import LinkGuard
from scrapedemo.sources import Source, parse_books
from scrapedemo.store import Store

NO_FAULTS = dict(p429=0, p500=0, p_challenge=0, p_empty=0)


def crawl(tmp_path, pages=20, name="t.db", seed_all=False, **faults):
    async def go():
        site = FakeSite(pages=pages, per_page=50, faults=Faults(**{**NO_FAULTS, **faults}))
        base = await site.start()
        store = Store(str(tmp_path / name))
        seeds = [f"{base}/catalogue/page-{i}.html" for i in range(1, (pages if seed_all else 1) + 1)]
        src = Source("cat", "http", seeds, parse_books, ("title", "price_gbp"), host_rate=500,
                     follow=r"/catalogue/(page-\d+|promo|report|out)\.html$|\.exe$")
        await Engine(store, [src], concurrency=8, breaker_cooldown_s=0.5,
                     guard=LinkGuard(allow_hosts={"127.0.0.1"}),
                     block_retry_s=0.2, verbose=False).run(max_seconds=30)
        await site.stop()
        return site, store
    return asyncio.run(go())


def n_items(store):
    return store.db.execute("SELECT COUNT(*) FROM items").fetchone()[0]


def test_follows_pagination_skips_honeypot(tmp_path):
    site, store = crawl(tmp_path)
    assert n_items(store) == 20 * 50
    assert site.stats.honeypot_hits == 0


def test_faults_are_retried_to_full_success(tmp_path):
    site, store = crawl(tmp_path, seed_all=True, p429=0.1, p500=0.1, p_challenge=0.05, p_empty=0.05)
    assert n_items(store) == 20 * 50                      # every page eventually valid
    outcomes = dict(store.db.execute("SELECT outcome, COUNT(*) FROM fetches GROUP BY 1").fetchall())
    assert outcomes.get("rate_limited") and outcomes.get("server_error")


def test_layout_change_trips_breaker_and_writes_nothing_bad(tmp_path):
    site, store = crawl(tmp_path, pages=60, seed_all=True, drift_after=15)
    ok_pages = store.db.execute("SELECT COUNT(*) FROM fetches WHERE outcome='ok'").fetchone()[0]
    assert ok_pages < 60
    assert n_items(store) == ok_pages * 50                # only validated pages stored
    alerts = [m for (m,) in store.db.execute("SELECT message FROM alerts")]
    assert any("circuit OPEN" in m for m in alerts)


def test_classifier():
    assert D.classify_status(200, CHALLENGE) == D.BLOCKED            # challenge served as 200
    assert D.classify_status(429, "") == D.RATE_LIMITED
    assert D.classify_status(503, "", {"retry-after": "5"}) == D.RATE_LIMITED
    assert D.classify_status(403, "") == D.BLOCKED
    assert D.classify_status(404, "") == D.NOT_FOUND
    assert D.classify_status(None, "") == D.NETWORK
    assert D.classify_status(200, "<html>fine</html>") is None
    assert parse_books("<html><ol></ol></html>", "http://x/").invalid   # empty 200 = soft block


def test_dedup_and_change_detection(tmp_path):
    s = Store(str(tmp_path / "d.db"))
    assert s.upsert_items("x", [("a", {"v": 1}), ("b", {"v": 2})]) == (2, 0, 0)
    assert s.upsert_items("x", [("a", {"v": 1}), ("b", {"v": 3})]) == (0, 1, 1)
    assert s.enqueue("x", ["u1", "u2"]) == 2
    assert s.enqueue("x", ["u1", "u3"]) == 1                          # URL queued once


def test_crash_recovery_requeues_leased_tasks(tmp_path):
    s = Store(str(tmp_path / "r.db"))
    s.enqueue("x", ["u1", "u2"])
    leased = s.claim(["x"], 10, lease_s=60)
    assert len(leased) == 2 and s.claim(["x"], 10) == []              # nothing left to claim
    assert s.recover_expired_leases(now=time.time() + 61) == 2        # worker "died"
    assert len(s.claim(["x"], 10)) == 2


def test_dead_letter_after_max_attempts(tmp_path):
    s = Store(str(tmp_path / "q.db"))
    s.enqueue("x", ["u"])
    for _ in range(3):
        (t,) = s.claim(["x"], 1)
        alive = s.retry(t.id, 0, "server_error", max_attempts=3)
    assert alive is False
    assert s.db.execute("SELECT state FROM tasks").fetchone()[0] == "dead"


def test_breaker_half_open_probe():
    b = Breaker(min_samples=4, threshold=0.5, cooldown_s=0.01)
    assert not any(b.record(D.SOFT_BLOCK) for _ in range(3))
    assert b.record(D.SOFT_BLOCK) and b.open and b.half_open
    time.sleep(0.02)
    assert b.allowance(64) == Breaker.PROBES
    assert b.record(D.SOFT_BLOCK) and b.trips == 2                    # failed probe: longer pause
    time.sleep(0.03)
    assert not b.record(D.OK) and not b.half_open and b.trips == 0     # passed probe: closed
