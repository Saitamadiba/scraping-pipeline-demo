"""The numbers the job ad asks for, per source: items/day, sources, success rate, freshness."""
from __future__ import annotations

import time

from .store import Store


def report(store: Store, since: float = 0.0) -> str:
    db = store.db
    out = []
    rows = db.execute(
        """SELECT source, COUNT(*), SUM(outcome='ok'), MIN(ts), MAX(ts), SUM(n_new),
                  GROUP_CONCAT(DISTINCT route)
           FROM fetches WHERE ts>=? GROUP BY source ORDER BY source""", (since,)).fetchall()
    hdr = (f"{'source':<12} {'route':<13} {'fetches':>8} {'1st-try ok':>10} {'pages ok':>9} "
           f"{'dead':>5} {'items':>9} {'items/s':>9} {'p50 ms':>7} {'newest':>8}")
    out += [hdr, "-" * len(hdr)]
    tot_items = tot_secs = 0.0
    for src, n, ok, t0, t1, new, routes in rows:
        tasks = db.execute(
            "SELECT COUNT(*), SUM(state='done' AND last_outcome='ok'), SUM(state='dead') FROM tasks "
            "WHERE source=? AND last_outcome IS NOT NULL AND last_outcome NOT IN ('quarantined','robots')",
            (src,)).fetchone()
        first = db.execute(
            "SELECT COUNT(*), SUM(outcome='ok') FROM (SELECT url, outcome, MIN(ts) FROM fetches "
            "WHERE source=? AND ts>=? GROUP BY url)", (src, since)).fetchone()
        ms = [r[0] for r in db.execute(
            "SELECT ms FROM fetches WHERE source=? AND ts>=? AND outcome='ok' ORDER BY ms", (src, since))]
        p50 = ms[len(ms) // 2] if ms else 0
        items = db.execute("SELECT COUNT(*), MAX(last_seen) FROM items WHERE source=?", (src,)).fetchone()
        secs = max(1e-9, (t1 or 0) - (t0 or 0))
        tot_items += new or 0
        tot_secs = max(tot_secs, secs)
        fresh = f"{time.time() - items[1]:.0f}s" if items[1] else "-"
        out.append(
            f"{src:<12} {routes:<13} {n:>8} {100 * (first[1] or 0) / max(1, first[0]):>9.1f}% "
            f"{100 * (tasks[1] or 0) / max(1, tasks[0]):>8.1f}% {tasks[2] or 0:>5} {items[0]:>9} "
            f"{(new or 0) / secs:>9.1f} {p50:>7.0f} {fresh:>8}")
    out.append("")
    br = db.execute("SELECT outcome, COUNT(*) FROM fetches WHERE ts>=? GROUP BY outcome ORDER BY 2 DESC",
                    (since,)).fetchall()
    out.append("fetch outcomes: " + ", ".join(f"{o}={c}" for o, c in br))
    q = db.execute("SELECT stage, verdict, COUNT(*), SUM(sightings), MIN(reasons) FROM quarantine "
                   "WHERE ts>=? GROUP BY stage, verdict, reasons ORDER BY 1, 3 DESC", (since,)).fetchall()
    if q:
        out.append("link guard (refused, never parsed or stored):")
        out += [f"  {st:<8} {vd:<10} {n:>3} url(s), seen {k:>6}x  {r[:110]}" for st, vd, n, k, r in q]
    alerts = db.execute("SELECT ts, source, level, message FROM alerts WHERE ts>=? ORDER BY ts",
                        (since,)).fetchall()
    if alerts:
        out.append("alerts:")
        if len(alerts) > 12:
            out.append(f"  ... {len(alerts) - 12} earlier alerts not shown")
        out += [f"  {time.strftime('%H:%M:%S', time.localtime(t))} [{lv}] {s}: {m[:160]}" for t, s, lv, m in alerts[-12:]]
    out.append("")
    out.append("columns: 1st-try ok = pages valid on the first request; pages ok = pages valid after "
               "retries (the success rate; pages refused by the link guard are excluded); dead = pages given up; items = unique items stored; "
               "newest = age of the freshest item")
    return "\n".join(out)
