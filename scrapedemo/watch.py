"""News and advisory watcher for the pipeline: the same loop as a server CVE watcher.

Each run collects findings from public sources, drops the ones already reported, and
prints a digest (or sends it to Telegram when WATCH_SEND=1). It changes nothing itself.

    python -m scrapedemo watch            # print what is new since the last run
    python -m scrapedemo watch --all      # print every current finding, new or not

What it watches, and why it matters to this pipeline:
  HIGH  a known vulnerability (OSV.dev) in a pinned dependency at the pinned version
  MED   a browser-engine bug exploited in the wild (CISA KEV: V8, Chromium, WebKit...);
        Lightpanda runs V8, so the render step is exposed to these
  MED   a watched upstream issue changed state (e.g. Lightpanda's Turnstile issue)
  MED   a threat feed came back empty or shrank by more than half (the link guard
        would silently lose coverage)
  INFO  a newer release of a pinned dependency, a new Lightpanda release
  INFO  a popular Hacker News story on scraping, bot detection or phishing techniques

Repeat rule: a finding is reported once; HIGH ones are repeated every 24 h while they last.
"""
from __future__ import annotations

import html
import json
import os
import re
import sys
import time
from pathlib import Path

UA = {"User-Agent": "scraping-pipeline-demo/0.1 (advisory watcher)"}
SEV_ORDER = {"HIGH": 0, "MED": 1, "INFO": 2}
REALERT_S = 24 * 3600
KEEP_S = 30 * 86400

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_DAYS = 14
KEV_WORDS = ("chromium", "chrome", "v8", "webkit", "firefox", "skia", "libwebp", "angle")
GH_REPO = "lightpanda-io/browser"
GH_ISSUES = {1869: "Cloudflare Turnstile support"}
HN_QUERIES = ("scraping", "scraper", "anti-bot", "bot detection", "headless browser", "lightpanda",
              "phishing", "malicious link", "cloudflare bot", "captcha")
# Algolia matches any word of a query, so a story is kept only if its TITLE holds one of these
HN_TITLE = re.compile(r"scrap(e|er|ers|ing)\b|crawl|anti-?bot|\bbots?\b|headless|lightpanda|phish|"
                      r"malicious (link|url)|captcha|turnstile|fingerprint|web bot auth", re.I)
HN_HOURS, HN_POINTS = 48, 100
FEED_DROP = 0.5


def pins(path: str | Path) -> dict[str, str]:
    out = {}
    for line in Path(path).read_text().splitlines():
        m = re.match(r"\s*([A-Za-z0-9_.\-]+)==([^\s;#]+)", line)
        if m:
            out[m.group(1).lower()] = m.group(2)
    return out


def _vkey(v: str) -> tuple:
    """'1.0.10-rc1' < '1.0.10' < '1.0.11'. Pre-releases sort below their final release."""
    m = re.match(r"v?(\d+(?:\.\d+)*)(.*)", v.strip())
    if not m:
        return ((), 0)
    nums = tuple(int(x) for x in m.group(1).split("."))
    nums += (0,) * (4 - len(nums))
    return (nums, 0 if m.group(2) else 1)


# ---------------- pure finding builders (tested offline) ----------------
# A finding is (severity, kind, key, message). The key decides "already reported".

def osv_findings(pinned: dict[str, str], results: list[dict]) -> list[tuple]:
    out = []
    for (name, ver), res in zip(pinned.items(), results):
        for v in res.get("vulns") or []:
            out.append(("HIGH", "dep-vuln", f"osv:{name}:{ver}:{v['id']}",
                        f"{name}=={ver} is affected by {v['id']} https://osv.dev/vulnerability/{v['id']}"))
    return out


def release_findings(pinned: dict[str, str], latest: dict[str, str]) -> list[tuple]:
    out = []
    for name, ver in pinned.items():
        new = latest.get(name)
        if new and _vkey(new) > _vkey(ver):
            out.append(("INFO", "dep-release", f"pypi:{name}:{new}",
                        f"{name} {new} is out (pinned {ver}); read its changelog before bumping"))
    return out


def gh_release_findings(releases: list[dict], pinned: str) -> list[tuple]:
    """Releases newer than the pinned build only (release candidates included: they say what is coming)."""
    return [("INFO", "upstream", f"gh-release:{GH_REPO}:{r['tag_name']}",
             f"Lightpanda {r['tag_name']} released {r.get('published_at', '')[:10]} (pinned {pinned}) "
             f"{r.get('html_url', '')}")
            for r in releases[:5]
            if not r.get("draft") and r.get("tag_name") and _vkey(r["tag_name"]) > _vkey(pinned)]


def gh_issue_findings(issues: dict[int, dict]) -> list[tuple]:
    out = []
    for num, issue in issues.items():
        state = issue.get("state", "?")
        if state == "closed":
            out.append(("MED", "upstream", f"gh-issue:{GH_REPO}#{num}:closed",
                        f"Lightpanda #{num} ({GH_ISSUES.get(num, issue.get('title', ''))}) was closed "
                        f"({issue.get('state_reason') or 'no reason given'}): re-test the browser route"))
        else:
            out.append(("INFO", "upstream", f"gh-issue:{GH_REPO}#{num}:open",
                        f"Lightpanda #{num} ({GH_ISSUES.get(num, issue.get('title', ''))}) still open, "
                        f"{issue.get('comments', 0)} comments"))
    return out


def kev_findings(kev: dict, now: float, days: int = KEV_DAYS) -> list[tuple]:
    out = []
    for v in kev.get("vulnerabilities", []):
        try:
            added = time.mktime(time.strptime(v["dateAdded"], "%Y-%m-%d"))
        except (KeyError, ValueError):
            continue
        if now - added > days * 86400:
            continue
        name = f"{v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')}".lower()
        if not any(re.search(rf"\b{re.escape(w)}\b", name) for w in KEV_WORDS):
            continue
        out.append(("MED", "browser-kev", f"kev:{v['cveID']}",
                    f"CISA KEV {v['cveID']} ({v.get('vendorProject')} {v.get('product')}, added {v['dateAdded']}): "
                    f"{v.get('vulnerabilityName', '')} — exploited in the wild. If it is a V8 bug, Lightpanda "
                    f"(which embeds V8) is exposed until it ships the fix; either way the render step "
                    f"stays in its throwaway container"))
    return out


def hn_findings(hits: list[dict], now: float, hours: int = HN_HOURS, points: int = HN_POINTS) -> list[tuple]:
    out, seen = [], set()
    for h in hits:
        oid = h.get("objectID")
        if oid in seen or (h.get("points") or 0) < points or now - (h.get("created_at_i") or 0) > hours * 3600:
            continue
        if not HN_TITLE.search(h.get("title") or ""):
            continue
        seen.add(oid)
        out.append(("INFO", "news", f"hn:{oid}", f"HN ({h.get('points')} pts): {h.get('title', '')} "
                    f"https://news.ycombinator.com/item?id={oid}"))
    return out


def feed_findings(counts: dict[str, int], previous: dict[str, int]) -> list[tuple]:
    out = []
    for name, n in counts.items():
        before = previous.get(name)
        if n == 0:
            out.append(("MED", "feed", f"feed:{name}:empty",
                        f"threat feed {name} is empty or unreachable: the link guard has lost that coverage"))
        elif before and n < before * FEED_DROP:
            out.append(("MED", "feed", f"feed:{name}:drop:{n}",
                        f"threat feed {name} shrank from {before:,} to {n:,} entries: check the source format"))
    return out


def due(findings: list[tuple], state: dict, now: float, force: bool = False) -> list[tuple]:
    """New keys, or HIGH ones last reported >= 24 h ago."""
    out = []
    for f in findings:
        last = state.get(f[2])
        if force or last is None or (f[0] == "HIGH" and now - last >= REALERT_S):
            out.append(f)
    return out


def render(alerts: list[tuple], na: list[str], as_html: bool = False) -> str:
    icon = {"HIGH": "🔴", "MED": "🟠", "INFO": "🔵"}
    esc = html.escape if as_html else (lambda s: s)
    b = (lambda s: f"<b>{s}</b>") if as_html else (lambda s: s)
    lines = [f"🛰️ {b('SCRAPER WATCH')} (alert-only; nothing was changed)"]
    for sev, kind, _, msg in sorted(alerts, key=lambda f: (SEV_ORDER[f[0]], f[1])):
        lines.append(f"{icon[sev]} {b(sev)} [{kind}] {esc(msg)}")
    if not alerts:
        lines.append("nothing new")
    if na:
        lines.append("n/a: " + esc(", ".join(na)))
    lines.append(f"🕒 {time.strftime('%Y-%m-%d %H:%M', time.gmtime())} UTC")
    return "\n".join(lines)


# ---------------- I/O ----------------

def collect(now: float, req_path: Path, feeds_dir: Path, state: dict) -> tuple[list[tuple], list[str], dict]:
    import httpx
    from .linkguard import load_feeds

    findings, na = [], []
    pinned = pins(req_path)
    with httpx.Client(headers=UA, timeout=30, follow_redirects=True) as c:
        def get(url, **kw):
            r = c.get(url, **kw)
            r.raise_for_status()
            return r.json()

        try:
            body = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pinned.items()]}
            r = c.post("https://api.osv.dev/v1/querybatch", json=body)
            r.raise_for_status()
            findings += osv_findings(pinned, r.json().get("results", []))
        except (httpx.HTTPError, ValueError):
            na.append("osv")

        latest = {}
        for name in pinned:
            try:
                latest[name] = get(f"https://pypi.org/pypi/{name}/json")["info"]["version"]
            except (httpx.HTTPError, ValueError, KeyError):
                na.append(f"pypi:{name}")
        findings += release_findings(pinned, latest)

        gh = {"Accept": "application/vnd.github+json"}
        try:
            findings += gh_release_findings(get(f"https://api.github.com/repos/{GH_REPO}/releases",
                                                params={"per_page": 5}, headers=gh), pinned.get("lightpanda", "0"))
        except (httpx.HTTPError, ValueError):
            na.append("github:releases")
        issues = {}
        for num in GH_ISSUES:
            try:
                issues[num] = get(f"https://api.github.com/repos/{GH_REPO}/issues/{num}", headers=gh)
            except (httpx.HTTPError, ValueError):
                na.append(f"github:#{num}")
        findings += gh_issue_findings(issues)

        try:
            findings += kev_findings(get(KEV_URL), now)
        except (httpx.HTTPError, ValueError):
            na.append("cisa-kev")

        hits = []
        for q in HN_QUERIES:
            try:
                hits += get("https://hn.algolia.com/api/v1/search_by_date",
                            params={"query": q, "tags": "story", "hitsPerPage": 20,
                                    "numericFilters": f"created_at_i>{int(now) - HN_HOURS * 3600}"})["hits"]
            except (httpx.HTTPError, ValueError, KeyError):
                na.append(f"hn:{q}")
        findings += hn_findings(hits, now)

    _, _, counts = load_feeds(str(feeds_dir))
    findings += feed_findings(counts, state.get("_feed_counts", {}))
    return findings, na, counts


def send(text: str) -> bool:
    import httpx
    tok, chat = os.environ.get("WATCH_TG_TOKEN"), os.environ.get("WATCH_TG_CHAT")
    if os.environ.get("WATCH_SEND") != "1" or not tok or not chat:
        return False
    try:
        r = httpx.post(f"https://api.telegram.org/bot{tok}/sendMessage", timeout=30,
                       data={"chat_id": chat, "text": text[:4000], "parse_mode": "HTML",
                             "disable_web_page_preview": "true"})
        return r.status_code == 200 and bool(r.json().get("ok"))
    except Exception as e:                      # never echo the URL: it holds the token
        print(f"telegram send failed: {type(e).__name__}", file=sys.stderr)
        return False


def main(state_path: Path, req_path: Path, feeds_dir: Path, show_all: bool = False) -> int:
    now = time.time()
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError):
        state = {}
    findings, na, counts = collect(now, req_path, feeds_dir, state)
    alerts = findings if show_all else due(findings, state, now)
    sending = os.environ.get("WATCH_SEND") == "1"
    if alerts or show_all:
        print(render(alerts, na))
        ok = send(render(alerts, na, as_html=True)) if alerts else True
        if ok or not sending:
            for f in alerts:
                state[f[2]] = now
    else:
        print(render([], na))
    current = {f[2] for f in findings}
    state = {k: v for k, v in state.items() if k.startswith("_") or k in current or now - v < KEEP_S}
    state["_feed_counts"] = {k: v for k, v in counts.items() if v} or state.get("_feed_counts", {})
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    os.replace(tmp, state_path)
    print(f"findings={len(findings)} reported={len(alerts)} n/a={len(na)} "
          + " ".join(f"{s}:{sum(1 for f in findings if f[0] == s)}" for s in SEV_ORDER), file=sys.stderr)
    return 0
