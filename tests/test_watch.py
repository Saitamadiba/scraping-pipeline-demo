"""Offline tests for the advisory watcher: fixtures in the shape each public API returns."""
import time

from scrapedemo import watch as w

NOW = time.mktime(time.strptime("2026-12-18", "%Y-%m-%d"))
PINS = {"httpx": "0.29.0", "lightpanda": "1.0.9"}


def test_pins_parses_requirements(tmp_path):
    p = tmp_path / "r.txt"
    p.write_text("httpx==0.29.0\n# c\nSelectolax==1.0.2  # note\nfoo>=1\n")
    assert w.pins(p) == {"httpx": "0.29.0", "selectolax": "1.0.2"}


def test_osv_vuln_is_high_and_keyed_by_version():
    f = w.osv_findings(PINS, [{"vulns": [{"id": "GHSA-xxxx"}]}, {}])
    assert [(x[0], x[2]) for x in f] == [("HIGH", "osv:httpx:0.29.0:GHSA-xxxx")]


def test_release_only_when_newer():
    f = w.release_findings(PINS, {"httpx": "0.30.0", "lightpanda": "1.0.9"})
    assert [x[2] for x in f] == ["pypi:httpx:0.30.0"]
    assert w.release_findings(PINS, {"httpx": "0.28.1"}) == []


def test_issue_closed_is_med_open_is_info():
    f = w.gh_issue_findings({1869: {"state": "closed", "state_reason": "completed"}})
    assert f[0][0] == "MED" and "re-test" in f[0][3]
    assert w.gh_issue_findings({1869: {"state": "open", "comments": 3}})[0][0] == "INFO"


def test_kev_keeps_recent_browser_entries_only():
    kev = {"vulnerabilities": [
        {"cveID": "CVE-A", "vendorProject": "Google", "product": "Chromium V8", "dateAdded": "2026-12-15",
         "vulnerabilityName": "type confusion"},
        {"cveID": "CVE-B", "vendorProject": "Google", "product": "Chromium", "dateAdded": "2026-10-01"},
        {"cveID": "CVE-C", "vendorProject": "Microsoft", "product": "Exchange", "dateAdded": "2026-12-16"},
        {"cveID": "CVE-D", "vendorProject": "Apple", "product": "Multiple Products", "dateAdded": "2026-12-17",
         "vulnerabilityName": "WebKit use-after-free"},
    ]}
    assert [x[2] for x in w.kev_findings(kev, NOW)] == ["kev:CVE-A", "kev:CVE-D"]


def test_hn_threshold_window_and_dedup():
    hits = [{"objectID": "1", "points": 150, "created_at_i": NOW - 3600, "title": "Scraping at scale"},
            {"objectID": "1", "points": 150, "created_at_i": NOW - 3600, "title": "Scraping at scale"},
            {"objectID": "2", "points": 20, "created_at_i": NOW - 3600, "title": "A new scraper"},
            {"objectID": "3", "points": 500, "created_at_i": NOW - 72 * 3600, "title": "Phishing kit"},
            {"objectID": "4", "points": 900, "created_at_i": NOW - 3600, "title": "I don't want your output"}]
    assert [x[2] for x in w.hn_findings(hits, NOW)] == ["hn:1"]


def test_feed_empty_or_halved():
    f = w.feed_findings({"openphish": 0, "phishing_army": 60_000, "x": 900}, {"phishing_army": 150_000, "x": 1000})
    assert sorted(x[2] for x in f) == ["feed:openphish:empty", "feed:phishing_army:drop:60000"]


def test_due_reports_once_and_repeats_high_daily():
    high = ("HIGH", "dep-vuln", "k1", "m")
    info = ("INFO", "news", "k2", "m")
    assert w.due([high, info], {}, NOW) == [high, info]
    seen = {"k1": NOW - 3600, "k2": NOW - 3600}
    assert w.due([high, info], seen, NOW) == []
    seen = {"k1": NOW - 25 * 3600, "k2": NOW - 25 * 3600}
    assert w.due([high, info], seen, NOW) == [high]


def test_render_escapes_for_telegram():
    out = w.render([("INFO", "news", "k", "a <b> & c")], [], as_html=True)
    assert "a &lt;b&gt; &amp; c" in out


def test_releases_newer_than_pin_only():
    rels = [{"tag_name": t} for t in ("1.0.10-rc1", "1.0.9", "1.0.9-rc1", "1.0.8")]
    assert [x[2].rsplit(":", 1)[1] for x in w.gh_release_findings(rels, "1.0.9")] == ["1.0.10-rc1"]
    assert w._vkey("1.0.10") > w._vkey("1.0.10-rc1") > w._vkey("1.0.9")
