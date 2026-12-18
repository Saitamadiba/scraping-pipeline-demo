# scraping-pipeline-demo

A small, complete web-collection pipeline in Python, built to show **how a scraper stays
reliable and safe**, not just how it fetches a page: route choice per source, a durable queue
with retries and dedup, validation that refuses bad pages, per-source circuit breakers, a
**malicious-link guard**, and the three numbers that matter — **items per day, number of
sources, success rate**.

## Results

**Live run** (5 public sources that welcome scraping, 2 requests/second per site, ~40 s):

| source | what it is | route | pages ok after retries | items |
|---|---|---|---|---|
| books | books.toscrape.com catalogue | HTTP + HTML parse | 100 % (50/50) | 1,000 |
| quotes_js | quotes.toscrape.com/js — content built by JavaScript | auto: HTTP found no data → switched itself to **Lightpanda** headless browser | 100 % (10/10) | 100 |
| quotes_auth | quotes.toscrape.com behind a form login with CSRF token | HTTP + session, re-login on expiry | 100 % (10/10) | 100 |
| oscars | scrapethissite.com AJAX page | the page's **hidden JSON endpoint** called directly (no browser) | 100 % (6/6) | 87 |
| hn | Hacker News official API | API | 100 % (151/151) | 150 |

**Stress run** against a local hostile site (`fakesite.py`) that injects 429s with Retry-After,
a server-side rate cap, 500s, Cloudflare-style challenge pages served as **200 OK**, empty
200 pages, and a hidden honeypot link on every page:

- 4,000 pages / **200,000 unique items**; 95.8 % of pages valid on the first request,
  **100 % after retries**, 0 pages given up, **0 honeypot hits**.
- 99 % of items stored after 23 s = **~8,500 items/s from one Python process** (~730 M/day if
  sustained). This is a local benchmark: a real target's latency and rate limits set the
  real ceiling, which is why throughput scales by adding workers, not by hammering a site.
- **Layout change mid-run** (`--drift-after 800`): pages start returning 0 items. The validator
  flags them, the source's circuit breaker opens, re-probes with 2 requests after 5 s, 10 s,
  20 s… and **no row from a changed page is ever stored** (35,050 items = exactly 701 valid
  pages × 50). An alert names the cause: `only 0 items: empty page or layout changed`.

**Malicious links and pages** (same stress run): every catalogue page also carries a
`javascript:` link, a link to the cloud-metadata address `169.254.169.254`, a
`https://www.paypal.com@login-check.example/` credentials trick, a `paypa1-secure-login.top`
look-alike and an `invoice.exe` download, plus three booby-trapped in-site URLs. Over 4,000
pages the guard checked 240,000 links: the `.exe` and the metadata address were **never
requested**; the page with a hidden iframe + `eval(atob(…))`, the Windows executable served as
`text/html`, and the redirect to `169.254.169.254` were each stopped (at content, content and
redirect hop); **0 items** came from any of them, and the 200,000 real items were unaffected.
Cost: about 13 % of throughput (~7,400 items/s with the guard vs ~8,500 without).
The live run loads 151,192 phishing domains (Phishing Army) + 300 phishing URLs (OpenPhish)
with no false positive on the five real sources.

## The link guard (`scrapedemo/linkguard.py`)

A crawler follows links it did not choose. The guard decides **allow / quarantine / block**
with a score and plain-English reasons, at four points:

| when | checks | on failure |
|---|---|---|
| before a link is queued | scheme is not http(s) (`javascript:`, `data:`, `file:`); credentials / `@` in the host; private, loopback, link-local or metadata IPs and internal names (SSRF); executable or script downloads; threat-feed hit; scored: punycode or mixed-script host (homographs), brand look-alikes (`paypa1`, `rnicrosoft`), brand in a subdomain of another domain, raw IP, odd port, encoded host, open-redirect parameter to another site, heavily abused TLDs | never fetched |
| before the request | DNS answer is internal (DNS rebinding) | never fetched |
| at every redirect hop | the hop's URL goes through the link checks again | stopped at the hop |
| after the download | executable / archive magic bytes behind a page URL, oversize body, hidden cross-site iframe, `eval(atob(…))`, `document.write(unescape(…))`, long `fromCharCode` chains, big base64 blobs, password forms or meta-refresh pointing to another site | not parsed, no items, no links followed; URL, reasons and SHA-256 kept in `quarantine` |

Threat feeds: OpenPhish community feed and Phishing Army blocklist (free, cached 6 h);
URLhaus is added when an abuse.ch Auth-Key is set in `URLHAUS_AUTH_KEY` (free, required since
October 2026).

**Limits, stated plainly:** this is static analysis plus threat intelligence, not detonation.
New or well-hidden code, or content shown only to real browsers, can pass. The headless browser
fetches a page's sub-resources itself, outside these checks, so in production it runs in a
disposable container with no credentials and no route to the internal network, and quarantined
items go to a detonation service (VM sandbox or commercial URL scanner) for a second opinion.

## How it works

```
 seeds / discovered links
          │
   ┌──────▼───────┐   lease + attempts + next_at     ┌───────────────┐
   │ SQLite queue │◄─────────────────────────────────│ retry policy  │
   │ unique(url)  │  (Kafka topic + consumer group   │ 429: Retry-   │
   └──────┬───────┘   offsets in production)          │ After, AIMD   │
          │ claim                                     │ 5xx: backoff  │
   ┌──────▼────────────────────────┐                  │ + jitter      │
   │ route per source              │                  │ dead-letter   │
   │  api / http  → httpx           │                  └───────▲───────┘
   │  browser     → Lightpanda      │                          │
   │  auto        → http, escalate  │                          │
   └──────┬────────────────────────┘                          │
   ┌──────▼──────────┐  blocked / soft_block / 5xx / 429 ─────┘
   │ classify        │  (challenge markers in a 200 = blocked)
   │ parse + VALIDATE│──► circuit breaker per source (pause, probe, alert)
   └──────┬──────────┘
   ┌──────▼──────────┐
   │ items           │ unique(source,key) + content hash → new / changed / duplicate
   └─────────────────┘
   every fetch logged → report: success rate, items/s, p50 latency, freshness, alerts
```

- `scrapedemo/store.py`: queue with leases (crash → lease expires → task retried), dedup of URLs
  and items, change detection by content hash, dead-letter after 6 attempts.
- `scrapedemo/detect.py`: one outcome per response; the dangerous case is the 200 that is not data.
- `scrapedemo/fetch.py`: httpx and Lightpanda behind one interface; per-host adaptive rate limit
  (halves on 429, recovers on success); robots.txt honoured; honest User-Agent.
- `scrapedemo/engine.py`: the loop, route escalation, re-login on session expiry, breakers.
- `scrapedemo/sources.py`: each source = route + parser + validator. Links hidden from humans
  (`display:none`, `hidden`, `aria-hidden`) are never followed (honeypot guard).
- `scrapedemo/linkguard.py`: the malicious-link guard (above).
- `scrapedemo/fakesite.py`: the hostile test site; `tests/`: 29 tests (faults retried to 100 %,
  layout change writes nothing, honeypot, crash recovery, dedup, dead-letter, breaker probe,
  18 link verdicts, content checks, DNS rebinding, traps never requested).

## On anti-bot protection

This demo deliberately contains **no fingerprint spoofing, proxy rotation or CAPTCHA
solving**. Its job is to make blocks *visible and cheap*: a blocked source is detected
(including challenge pages served as 200), paused, retried slowly and reported, while the
other sources keep running. Getting access to a protected source is then a decision with the
data owner and the client: an official API or feed, a data licence, an allow-listed / signed
bot (e.g. Cloudflare Web Bot Auth, which Lightpanda supports), or an access provider the client
contracts. The cheapest gains come first: call the JSON endpoint the page itself uses, fetch
only what changed, and keep per-site request rates low.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m scrapedemo live                      # 5 live sources, ~40 s, polite
.venv/bin/python -m scrapedemo bench --pages 4000 --fresh
.venv/bin/python -m scrapedemo bench --pages 2000 --drift-after 800 --max-seconds 40 --db drift.db --fresh
.venv/bin/python -m pytest -q tests
```

## What production would add
Kafka (or SQS/Redis Streams) instead of SQLite so many workers on many machines share the queue;
a metrics backend (Prometheus/Grafana) with alerts on success rate and freshness per source;
parser versioning with a replay of stored raw pages after a layout change; screenshots through a
pool of full browsers when a page must be captured as rendered (Lightpanda renders text only).

## Watcher: advisories and news that concern this pipeline

`python -m scrapedemo watch` works like a server CVE watcher. It checks public sources, keeps only what is new since its last run (state in `.watch_state.json`), and prints a digest. It changes nothing.

| Level | What it means | Source |
|---|---|---|
| HIGH | a pinned dependency has a known vulnerability at the pinned version (repeated daily while it lasts) | OSV.dev |
| MED | a browser-engine bug is exploited in the wild (Lightpanda embeds V8) | CISA KEV |
| MED | a watched Lightpanda issue changed state (Turnstile, #1869) | GitHub |
| MED | a threat feed came back empty or lost more than half its entries | the link guard's feeds |
| INFO | a newer dependency release; a Lightpanda release newer than the pinned build | PyPI, GitHub |
| INFO | a Hacker News story (≥100 points, 48 h) on scraping, bot detection or phishing | HN Algolia |

Schedule it like any job, e.g. hourly with cron: `23 * * * * cd /path/to/repo && .venv/bin/python -m scrapedemo watch`.
For Telegram instead of stdout set `WATCH_SEND=1`, `WATCH_TG_TOKEN` and `WATCH_TG_CHAT`; a failed send is retried next run and the token never appears in logs.

## Licence

Source-available for **evaluation only**, under the [PolyForm Strict License 1.0.0](LICENSE.md): you may
read and run it for personal study or noncommercial evaluation. Commercial use, modification and
redistribution are not permitted. For any other use, ask the author.
