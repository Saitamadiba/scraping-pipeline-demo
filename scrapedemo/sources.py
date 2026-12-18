"""Source definitions. Each source says how to reach it, how to parse it, and what a GOOD page
looks like (the validator), so a changed layout is caught instead of stored.

All live sources are public sandboxes built for scraping practice or official public APIs:
  books        books.toscrape.com            server HTML        -> http
  quotes_js    quotes.toscrape.com/js/       built by JavaScript -> auto (http, escalates to browser)
  quotes_auth  quotes.toscrape.com/login     form login + CSRF   -> http with a session
  oscars       scrapethissite.com AJAX page  hidden JSON endpoint behind the page -> api
  hn           Hacker News official API      JSON               -> api
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin

from bs4 import BeautifulSoup          # only for the login form
from selectolax.lexbor import LexborHTMLParser

Item = tuple[str, dict]


@dataclass
class Parsed:
    items: list[Item]
    links: list[str] = field(default_factory=list)
    # set when the page is valid HTTP but not a page we can trust (validation failure)
    invalid: str | None = None


@dataclass
class Source:
    name: str
    route: str                                  # api | http | browser | auto
    seeds: list[str]
    parse: Callable[[str, str], Parsed]
    required: tuple[str, ...]
    min_items: int = 1
    host_rate: float = 2.0                      # polite requests/second for its host
    login: Callable | None = None               # async fn(client) -> None, for sources behind a login
    wait_selector: str | None = None            # for the browser route
    follow: str | None = None                   # regex: which in-scope links to crawl (None = all)


def _visible(a) -> bool:
    """Honeypot guard: never follow links a human cannot see."""
    at = a.attributes
    style = (at.get("style") or "").replace(" ", "").lower()
    if "display:none" in style or "visibility:hidden" in style:
        return False
    if "hidden" in at or at.get("aria-hidden") == "true":
        return False
    cls = at.get("class") or ""
    return not any(c in cls for c in ("hidden", "sr-only", "honeypot"))


def _next_links(doc, base: str, selector: str) -> list[str]:
    return [urljoin(base, a.attributes["href"]) for a in doc.css(selector)
            if a.attributes.get("href") and _visible(a)]


def _text(node) -> str | None:
    return node.text(strip=True) if node is not None else None


def _validate(items: list[Item], required: tuple[str, ...], min_items: int) -> str | None:
    if len(items) < min_items:
        return f"only {len(items)} items (expected >= {min_items}): empty page or layout changed"
    missing = sum(1 for _, d in items if any(d.get(f) in (None, "", []) for f in required))
    if missing / len(items) > 0.10:
        return f"{missing}/{len(items)} items miss required fields {required}: layout changed"
    return None


def _h(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


# ---- books.toscrape.com ------------------------------------------------------------------
RATING = {"One": 1, "Two": 2, "Three": 3, "Four": 4, "Five": 5}


def parse_books(html: str, url: str) -> Parsed:
    doc = LexborHTMLParser(html)
    items = []
    for art in doc.css("article.product_pod"):
        a = art.css_first("h3 a")
        price = _text(art.css_first("p.price_color"))
        rating = art.css_first("p.star-rating")
        rcls = [c for c in ((rating.attributes.get("class") or "").split() if rating else []) if c in RATING]
        items.append((urljoin(url, a.attributes.get("href") or "") if a else "", {
            "title": a.attributes.get("title") if a else None,
            "price_gbp": float(price.lstrip("£Â")) if price else None,
            "rating": RATING[rcls[0]] if rcls else None,
            "in_stock": "In stock" in (art.text() or ""),
        }))
    p = Parsed(items, _next_links(doc, url, "a"))       # all visible links: guard + follow filter
    p.invalid = _validate(items, ("title", "price_gbp"), 1)
    return p


# ---- quotes.toscrape.com (JS and logged-in variants share the markup) ----------------------
def _parse_quotes(html: str, url: str, logged_in_check: bool) -> Parsed:
    doc = LexborHTMLParser(html)
    if logged_in_check and doc.css_first('a[href="/logout"]') is None:
        return Parsed([], [], invalid="session expired: no Logout link (re-login needed)")
    items = []
    for q in doc.css("div.quote"):
        d = {"text": _text(q.css_first(".text")), "author": _text(q.css_first(".author")),
             "tags": [t.text(strip=True) for t in q.css(".tag")]}
        if logged_in_check:                              # link only shown to logged-in users
            gr = [a for a in q.css("a") if "Goodreads" in (a.text() or "")]
            d["goodreads"] = gr[0].attributes.get("href") if gr else None
        items.append((_h(d["text"] or "", d["author"] or ""), d))
    p = Parsed(items, _next_links(doc, url, "li.next a"))
    req = ("text", "author", "goodreads") if logged_in_check else ("text", "author")
    p.invalid = _validate(items, req, 1)
    return p


async def quotes_login(client) -> None:
    """Form login with a CSRF token (the sandbox accepts any demo credentials)."""
    r = await client.get("https://quotes.toscrape.com/login")
    token = BeautifulSoup(r.text, "html.parser").find("input", attrs={"name": "csrf_token"})["value"]
    await client.post("https://quotes.toscrape.com/login",
                      data={"csrf_token": token, "username": "demo", "password": "demo"})


def parse_quotes_js(html, url):
    return _parse_quotes(html, url, logged_in_check=False)


def parse_quotes_auth(html, url):
    return _parse_quotes(html, url, logged_in_check=True)


# ---- scrapethissite AJAX: the JSON endpoint the page itself calls ---------------------------
def parse_oscars(text: str, url: str) -> Parsed:
    try:
        rows = json.loads(text)
    except json.JSONDecodeError:
        return Parsed([], [], invalid="not JSON: endpoint changed or blocked")
    items = [(f'{r.get("year")}|{(r.get("title") or "").strip()}', {
        "year": r.get("year"), "title": (r.get("title") or "").strip(),
        "awards": r.get("awards"), "nominations": r.get("nominations"),
        "best_picture": bool(r.get("best_picture")),
    }) for r in rows if isinstance(r, dict)]
    p = Parsed(items)
    p.invalid = _validate(items, ("year", "title", "nominations"), 1)
    return p


# ---- Hacker News official API -------------------------------------------------------------
HN = "https://hacker-news.firebaseio.com/v0"
HN_LIMIT = 150


def parse_hn(text: str, url: str) -> Parsed:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return Parsed([], [], invalid="not JSON")
    if url.endswith("topstories.json"):              # discovery page: no items, only links
        if not isinstance(obj, list) or not obj:
            return Parsed([], [], invalid="empty top-stories list")
        return Parsed([], [f"{HN}/item/{i}.json" for i in obj[:HN_LIMIT]])
    if not isinstance(obj, dict) or obj.get("deleted") or obj.get("dead"):
        return Parsed([])                             # a removed story is normal, not a block
    d = {k: obj.get(k) for k in ("title", "by", "score", "time", "url", "descendants")}
    p = Parsed([(str(obj.get("id")), d)])
    p.invalid = _validate(p.items, ("title", "by", "time"), 1)
    return p


def live_sources() -> list[Source]:
    return [
        Source("books", "http", ["https://books.toscrape.com/catalogue/page-1.html"],
               parse_books, ("title", "price_gbp"), follow=r"/catalogue/page-\d+\.html$"),
        Source("quotes_js", "auto", ["https://quotes.toscrape.com/js/"],
               parse_quotes_js, ("text", "author"), wait_selector="div.quote"),
        Source("quotes_auth", "http", ["https://quotes.toscrape.com/page/1/"],
               parse_quotes_auth, ("text", "author", "goodreads"), login=quotes_login),
        Source("oscars", "api",
               [f"https://www.scrapethissite.com/pages/ajax-javascript/?ajax=true&year={y}"
                for y in range(2010, 2016)],
               parse_oscars, ("year", "title", "nominations"), host_rate=1.0),
        Source("hn", "api", [f"{HN}/topstories.json"], parse_hn, ("title", "by", "time"),
               min_items=0, host_rate=10.0),
    ]
