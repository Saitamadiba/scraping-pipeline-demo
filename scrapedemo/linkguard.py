"""Malicious-link guard: check every link BEFORE it is fetched and every page AFTER, using
techniques attackers are known to use. A crawler follows links it did not choose; this is
the layer that stops it from being turned against its own network or from storing poison.

Verdicts: allow | quarantine | block, with a score and human-readable reasons.
  block       never fetched (hard rule or threat-feed hit)
  quarantine  never fetched if it is a link; if it is a fetched page: not parsed, no items
              stored, no links followed, only its hash + reasons kept for review

Link checks (no network):
  - scheme other than http/https (javascript:, data:, vbscript:, file:)          hard
  - credentials in the URL  (https://paypal.com@evil.example/)                   hard
  - host is a private / loopback / link-local / reserved IP (SSRF, cloud metadata) hard
  - executable / script / installer download (.exe .scr .msi .apk .js .hta …)     hard
  - host or URL on a threat feed (OpenPhish, Phishing Army, URLhaus with key)      hard
  - punycode / mixed scripts (homograph), brand lookalikes (paypa1, rnicrosoft),
    brand in a subdomain of another domain, IP-literal host, odd port, encoded host,
    open-redirect parameter to another site, abused TLDs, very long URL         scored
Fetch-time checks:
  - every redirect hop and the DNS answer are re-checked (DNS rebinding / redirect to
    169.254.169.254)                                                            hard
Content checks (fetched bytes):
  - binary disguised as a page (MZ/ELF/Mach-O/ZIP magic), oversize body           hard
  - hidden iframes, eval(atob(…)), document.write(unescape(…)), long
    fromCharCode chains, huge base64 blobs, meta-refresh or password forms
    pointing to another site                                                    scored

Honest limit: this is static analysis plus threat intelligence, not detonation. Code that is
new, well hidden or served only to real browsers can pass. Production adds a detonation
service (e.g. a VM sandbox or a commercial URL scanner) for quarantined items, and runs the
headless browser in a disposable container with no credentials and no access to the internal
network.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

ALLOW, QUARANTINE, BLOCK = "allow", "quarantine", "block"
QUARANTINE_SCORE = 4

DANGEROUS_EXT = {
    ".exe", ".scr", ".msi", ".msix", ".bat", ".cmd", ".com", ".pif", ".cpl", ".dll", ".jar",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".lnk", ".iso", ".img", ".vhd",
    ".apk", ".dmg", ".pkg", ".app", ".sh", ".docm", ".xlsm", ".pptm", ".one",
}
ABUSED_TLDS = {"zip", "mov", "top", "xyz", "click", "cfd", "sbs", "icu", "rest", "cam", "lol",
               "quest", "gq", "tk", "ml", "cf", "ga", "buzz", "monster"}
BRANDS = {"paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram",
          "whatsapp", "linkedin", "outlook", "office365", "dropbox", "docusign", "binance",
          "coinbase", "kraken", "metamask", "ledger", "revolut", "ubs", "postfinance", "swisscom",
          "dhl", "fedex", "steam", "github"}
# Real domains owned by those brands (labels), so they are never flagged as look-alikes.
BRAND_OWNED = {"googleapis", "googleusercontent", "gstatic", "googlevideo", "amazonaws", "amazonpay",
               "microsoftonline", "applecdn", "icloud", "fbcdn", "githubusercontent", "steampowered",
               "steamcommunity", "paypalobjects", "linkedinlearning", "dropboxusercontent", "binance-cdn"}
LURE_WORDS = ("login", "signin", "secure", "verify", "account", "support", "update", "wallet",
              "auth", "billing", "unlock", "recovery", "confirm", "service", "help")
REDIRECT_PARAMS = {"url", "u", "next", "redirect", "redirect_uri", "redirect_url", "return",
                   "returnurl", "return_to", "goto", "to", "dest", "destination", "target", "continue"}
TWO_LEVEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.in", "com.cn"}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a", "$": "s"})

MAGIC = [(b"MZ", "Windows executable"), (b"\x7fELF", "Linux executable"),
         (b"\xcf\xfa\xed\xfe", "macOS executable"), (b"\xca\xfe\xba\xbe", "macOS/Java binary"),
         (b"PK\x03\x04", "ZIP archive"), (b"Rar!", "RAR archive"), (b"7z\xbc\xaf", "7z archive"),
         (b"\xd0\xcf\x11\xe0", "OLE/Office document")]
MAX_BODY = 10_000_000

JS_PATTERNS = [
    (re.compile(r"eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(", re.I), 3, "eval of decoded string"),
    (re.compile(r"document\.write\s*\(\s*unescape\s*\(", re.I), 3, "document.write(unescape(...))"),
    (re.compile(r"(String\.fromCharCode\s*\([^)]{200,})", re.I), 2, "long String.fromCharCode chain"),
    (re.compile(r"[A-Za-z0-9+/]{4000,}={0,2}"), 2, "large base64 blob"),
    (re.compile(r"new\s+Function\s*\(\s*atob", re.I), 3, "Function() built from base64"),
    (re.compile(r"(window|document)\.location(\.href)?\s*=\s*['\"](data|javascript):", re.I), 3,
     "script redirect to data:/javascript:"),
]
IFRAME = re.compile(r"<iframe\b[^>]*>", re.I)
HIDDEN_ATTR = re.compile(r"(width\s*=\s*['\"]?0|height\s*=\s*['\"]?0|display\s*:\s*none|visibility\s*:\s*hidden)", re.I)
SRC_ATTR = re.compile(r"src\s*=\s*['\"]([^'\"]+)", re.I)
META_REFRESH = re.compile(r"<meta[^>]+http-equiv\s*=\s*['\"]?refresh[^>]*url\s*=\s*([^'\" >]+)", re.I)
PW_FORM = re.compile(r"<form\b[^>]*action\s*=\s*['\"]([^'\"]+)['\"][^>]*>(?:(?!</form>).){0,4000}?type\s*=\s*['\"]?password",
                     re.I | re.S)


@dataclass
class Verdict:
    verdict: str = ALLOW
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def add(self, points: int, reason: str, hard: bool = False) -> None:
        self.reasons.append(reason)
        self.score += points
        if hard:
            self.verdict = BLOCK
        elif self.verdict == ALLOW and self.score >= QUARANTINE_SCORE:
            self.verdict = QUARANTINE

    @property
    def ok(self) -> bool:
        return self.verdict == ALLOW


def registrable(host: str) -> str:
    """Approximate registrable domain (last 2 labels, 3 for known 2-level suffixes)."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _lev(a: str, b: str, cap: int = 3) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _bad_ip(ip: ipaddress._BaseAddress) -> bool:
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_multicast or ip.is_unspecified)


class LinkGuard:
    def __init__(self, bad_hosts: set[str] | None = None, bad_urls: set[str] | None = None,
                 allow_hosts: set[str] | None = None, resolve_dns: bool = True):
        self.bad_hosts = bad_hosts or set()
        self.bad_urls = bad_urls or set()
        self.allow_hosts = allow_hosts or set()     # exempt from the internal-address rule ONLY
        self.resolve_dns = resolve_dns
        self._dns: dict[str, tuple[float, list[str]]] = {}

    # ---- links -------------------------------------------------------------------------
    def check_url(self, url: str) -> Verdict:
        v = Verdict()
        raw = url.strip()
        try:
            p = urlsplit(raw)
        except ValueError:
            v.add(10, "unparseable URL", hard=True)
            return v
        scheme = p.scheme.lower()
        if scheme not in ("http", "https"):
            v.add(10, f"scheme '{scheme or 'none'}:' is not http(s)", hard=True)
            return v
        host = (p.hostname or "").lower()
        if not host:
            v.add(10, "no host", hard=True)
            return v
        trusted = host in self.allow_hosts
        if p.username or p.password or "@" in p.netloc:
            v.add(10, "credentials / '@' in the host part: the real host is after the '@'", hard=True)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if trusted:
            pass
        elif ip is not None:
            if _bad_ip(ip):
                v.add(10, f"internal address {ip} (SSRF / cloud metadata)", hard=True)
            else:
                v.add(2, "raw IP address instead of a domain")
        elif host in ("localhost",) or host.endswith((".local", ".internal", ".localhost")):
            v.add(10, f"internal host name {host}", hard=True)

        path = unquote(p.path).lower()
        ext = os.path.splitext(path)[1]
        if ext in DANGEROUS_EXT:
            v.add(10, f"executable or script download ({ext})", hard=True)

        reg = registrable(host)
        if host in self.bad_hosts or reg in self.bad_hosts or raw in self.bad_urls:
            v.add(10, "listed on a threat feed", hard=True)

        # homographs: punycode or non-ASCII letters from several scripts
        if "xn--" in host:
            v.add(3, "punycode host (possible look-alike characters)")
        try:
            uh = host.encode().decode("idna") if "xn--" in host else host
        except UnicodeError:
            uh = host
        scripts = {unicodedata.name(c, "?").split()[0] for c in uh if c.isalpha()}
        if len(scripts) > 1:
            v.add(3, f"host mixes scripts {sorted(scripts)}")

        # brand impersonation
        label = reg.split(".")[0]
        norm = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
        lured = "-" in label or any(w in label for w in LURE_WORDS)
        for b in BRANDS:
            if label == b or label in BRAND_OWNED:
                break
            typo = norm == b or (len(b) >= 5 and _lev(norm, b) <= 1)
            combo = len(b) >= 5 and b in norm and lured           # paypal-login, secure-ledgerwallet
            if typo or combo:
                v.add(4, f"looks like the brand '{b}' but the domain is {reg}")
                break
        else:
            sub = host[: -len(reg)].strip(".")
            hit = next((b for b in BRANDS if b in sub.split(".") or f"{b}-" in sub or f"-{b}" in sub), None)
            if hit:
                v.add(4, f"brand '{hit}' used in a subdomain of {reg}")

        if host.count(".") >= 5:
            v.add(1, "many subdomain levels")
        if len(raw) > 200:
            v.add(1, "very long URL")
        if p.port and p.port not in (80, 443, 8080, 8443) and not trusted:
            v.add(1, f"unusual port {p.port}")
        if "%" in p.netloc or "%25" in raw:
            v.add(2, "percent-encoded host or double encoding")
        if reg.rsplit(".", 1)[-1] in ABUSED_TLDS:
            v.add(1, f"top-level domain .{reg.rsplit('.', 1)[-1]} is heavily abused")
        for k, val in parse_qsl(p.query):
            if k.lower() in REDIRECT_PARAMS and re.match(r"(https?:)?//", unquote(val), re.I):
                target = urlsplit(unquote(val) if "//" in val else "//" + val).hostname or ""
                if target and registrable(target) != reg:
                    v.add(2, f"open-redirect parameter '{k}' to another site ({target})")
                    break
        return v

    async def check_resolved(self, url: str, loop) -> Verdict:
        """DNS check right before fetching: a public name that resolves to an internal address
        (DNS rebinding, or an attacker-controlled record) is blocked."""
        v = Verdict()
        host = (urlsplit(url).hostname or "").lower()
        if not self.resolve_dns or not host or host in self.allow_hosts:
            return v
        try:
            ipaddress.ip_address(host)
            return v                              # literals were already judged by check_url
        except ValueError:
            pass
        now = time.time()
        hit = self._dns.get(host)
        if not hit or now - hit[0] > 300:
            try:
                infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                addrs = sorted({i[4][0] for i in infos})
            except OSError:
                addrs = []
            self._dns[host] = hit = (now, addrs)
        for a in hit[1]:
            if _bad_ip(ipaddress.ip_address(a.split("%")[0])):
                v.add(10, f"{host} resolves to internal address {a}", hard=True)
                break
        return v

    # ---- fetched content ----------------------------------------------------------------
    def check_content(self, url: str, body: bytes | str, content_type: str = "") -> Verdict:
        v = Verdict()
        b = body.encode("utf-8", "replace") if isinstance(body, str) else body
        if len(b) > MAX_BODY:
            v.add(10, f"body of {len(b):,} bytes exceeds the {MAX_BODY:,} limit", hard=True)
            return v
        head = b[:8].lstrip()
        for magic, what in MAGIC:
            if head.startswith(magic):
                v.add(10, f"{what} served as '{content_type or 'unknown'}' at a page URL", hard=True)
                return v
        text = b.decode("utf-8", "replace") if isinstance(body, bytes) else body
        reg = registrable(urlsplit(url).hostname or "")
        for rx, pts, why in JS_PATTERNS:
            if rx.search(text):
                v.add(pts, why)
        for tag in IFRAME.findall(text):
            src = SRC_ATTR.search(tag)
            if HIDDEN_ATTR.search(tag) and src:
                t = urlsplit(src.group(1)).hostname
                if t and registrable(t) != reg:
                    v.add(4, f"hidden iframe loading another site ({t})")
                    break
        m = META_REFRESH.search(text)
        if m:
            t = urlsplit(m.group(1).strip("'\"")).hostname
            if t and registrable(t) != reg:
                v.add(2, f"meta refresh to another site ({t})")
        for action in PW_FORM.findall(text):
            t = urlsplit(action).hostname
            if t and registrable(t) != reg:
                v.add(4, f"password form posts to another site ({t})")
                break
        for a in re.findall(r"""href\s*=\s*['"]?\s*(javascript:|data:text/html)""", text, re.I)[:1]:
            v.add(1, f"link using {a.lower()}")
        return v


# ---- threat feeds -----------------------------------------------------------------------
FEEDS = {
    "openphish": "https://openphish.com/feed.txt",                                    # URLs
    "phishing_army": "https://phishing.army/download/phishing_army_blocklist.txt",    # domains
}


def load_feeds(cache_dir: str, max_age_s: float = 6 * 3600, fetch=True) -> tuple[set[str], set[str], dict]:
    """Download (at most every 6 h) and parse the free feeds. URLhaus is added when an
    abuse.ch Auth-Key is set in URLHAUS_AUTH_KEY (free, but required since 2026-10-21)."""
    import httpx
    os.makedirs(cache_dir, exist_ok=True)
    hosts, urls, counts = set(), set(), {}
    feeds = dict(FEEDS)
    if os.environ.get("URLHAUS_AUTH_KEY"):
        feeds["urlhaus"] = "https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv"
    for name, url in feeds.items():
        path = os.path.join(cache_dir, f"{name}.txt")
        stale = not os.path.exists(path) or time.time() - os.path.getmtime(path) > max_age_s
        if fetch and stale:
            try:
                hdr = {"User-Agent": "scraping-pipeline-demo/0.1"}
                if name == "urlhaus":
                    hdr["Auth-Key"] = os.environ["URLHAUS_AUTH_KEY"]
                r = httpx.get(url, headers=hdr, timeout=60, follow_redirects=True)
                if r.status_code == 200:
                    with open(path, "w") as f:
                        f.write(r.text)
            except httpx.HTTPError:
                pass
        if not os.path.exists(path):
            counts[name] = 0
            continue
        n = 0
        for line in open(path, errors="replace"):
            line = line.strip().strip('"')
            if not line or line.startswith("#"):
                continue
            if name == "urlhaus":
                cells = [c.strip('"') for c in line.split('","')]
                line = next((c for c in cells if c.startswith("http")), "")
                if not line:
                    continue
            if "://" in line:
                urls.add(line)
                h = urlsplit(line).hostname
                if h and name != "openphish":     # OpenPhish lists URLs on shared hosts: URL match only
                    hosts.add(h.lower())
            else:
                hosts.add(line.lower())
            n += 1
        counts[name] = n
    return hosts, urls, counts
