"""python -m scrapedemo live   -> crawl the 5 public sandbox/API sources politely, print the report
python -m scrapedemo bench  -> full-speed run against the local hostile site, print the report
python -m scrapedemo report -> report of an existing database
python -m scrapedemo watch  -> advisories + news that concern this pipeline, new since the last run
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import time

from .engine import Engine
from .linkguard import LinkGuard, load_feeds
import httpx

from .fakesite import FakeSiteProcess, Faults
from .report import report
from .sources import Source, live_sources, parse_books
from .store import Store


async def live(args) -> None:
    store = Store(args.db)
    t0 = time.time()
    srcs = [s for s in live_sources() if not args.only or s.name in args.only.split(",")]
    hosts, urls, counts = load_feeds(os.path.join(os.path.dirname(os.path.abspath(args.db)), ".feeds"))
    print(f"threat feeds loaded: {counts} -> {len(hosts):,} bad hosts, {len(urls):,} bad URLs")
    await Engine(store, srcs, concurrency=args.concurrency,
                 guard=LinkGuard(bad_hosts=hosts, bad_urls=urls)).run(max_seconds=args.max_seconds)
    print(report(store, since=t0 - 1))


async def bench(args) -> None:
    site = FakeSiteProcess(pages=args.pages, per_page=50,
                           faults=Faults(drift_after=args.drift_after, rate_limit_rps=args.server_rps))
    base = site.start()
    store = Store(args.db)
    src = Source("catalog", "http", [f"{base}/catalogue/page-{i}.html" for i in range(1, args.pages + 1)],
                 parse_books, ("title", "price_gbp"), host_rate=args.client_rps,
                 follow=r"/catalogue/(page-\d+|promo|report|out)\.html$|\.exe$")
    t0 = time.time()
    eng = Engine(store, [src], concurrency=args.concurrency, breaker_cooldown_s=5, verbose=True,
                 guard=LinkGuard(allow_hosts={"127.0.0.1"}))   # the local test server is trusted
    await eng.run(max_seconds=args.max_seconds)
    el = time.time() - t0
    stats = httpx.get(f"{base}/stats").json()
    site.stop()
    n = store.db.execute("SELECT COUNT(*) FROM items").fetchone()[0]
    # steady state = time to store 99% of the items (the rest is the retry tail, by design slow)
    ts = [r[0] for r in store.db.execute("SELECT first_seen FROM items ORDER BY first_seen")]
    t99 = (ts[int(len(ts) * 0.99) - 1] - t0) if ts else el
    print(report(store, since=t0 - 1))
    print(f"\nserver saw: {json.dumps(stats['by_kind'])}; honeypot hits: {stats['honeypot_hits']}; "
          f"booby-trap URLs requested: {json.dumps(stats['trap_hits'])}")
    print(f"link guard: {json.dumps(eng.link_stats)}")
    print(f"{n:,} unique items, total {el:.1f}s (incl. retry back-offs); 99% stored after {t99:.1f}s "
          f"= {0.99 * n / t99:,.0f} items/s on one crawler process "
          f"(~{0.99 * n / t99 * 86400 / 1e6:,.0f} M/day if sustained)")


def main() -> None:
    ap = argparse.ArgumentParser(prog="scrapedemo")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("live"); a.add_argument("--db", default="live.db")
    a.add_argument("--only"); a.add_argument("--concurrency", type=int, default=8)
    a.add_argument("--max-seconds", type=float, default=600)
    b = sub.add_parser("bench"); b.add_argument("--db", default="bench.db")
    b.add_argument("--pages", type=int, default=2000); b.add_argument("--concurrency", type=int, default=64)
    b.add_argument("--drift-after", type=int, default=None)
    b.add_argument("--server-rps", type=float, default=1500)
    b.add_argument("--client-rps", type=float, default=3000)
    b.add_argument("--max-seconds", type=float, default=300)
    b.add_argument("--fresh", action="store_true", help="delete the db first")
    r = sub.add_parser("report"); r.add_argument("--db", default="live.db")
    w = sub.add_parser("watch"); w.add_argument("--state", default=".watch_state.json")
    w.add_argument("--all", action="store_true", help="show every current finding, not only new ones")
    args = ap.parse_args()
    if getattr(args, "fresh", False) and os.path.exists(args.db):
        os.remove(args.db)
    if args.cmd == "live":
        asyncio.run(live(args))
    elif args.cmd == "bench":
        asyncio.run(bench(args))
    elif args.cmd == "watch":
        from pathlib import Path
        from .watch import main as watch_main
        root = Path(__file__).resolve().parent.parent
        raise SystemExit(watch_main(Path(args.state), root / "requirements.txt", root / ".feeds", args.all))
    else:
        print(report(Store(args.db)))


if __name__ == "__main__":
    main()
