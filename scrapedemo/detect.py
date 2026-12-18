"""Classify every response BEFORE trusting it.

The dangerous failure in scraping is not the 403: it is the "200 OK" that carries a challenge
page, an empty list or a changed layout. Those pass a naive status check and silently write
garbage or nothing. Every fetch therefore gets one outcome:

  ok            parsed and validated: the only outcome whose items are stored
  rate_limited  429 (or 503 + Retry-After): slow down, retry later
  blocked       401/403 or a challenge/CAPTCHA page: never parsed, counted by the breaker
  soft_block    200 but the page fails validation (empty, fields missing, layout changed)
  server_error  5xx: retry with backoff
  not_found     404/410: permanent, do not retry
  network       timeout / connection error: retry with backoff
  robots        disallowed by robots.txt: not fetched at all
"""
from __future__ import annotations

import re

OK, RATE_LIMITED, BLOCKED, SOFT_BLOCK = "ok", "rate_limited", "blocked", "soft_block"
SERVER_ERROR, NOT_FOUND, NETWORK, ROBOTS = "server_error", "not_found", "network", "robots"

RETRYABLE = {RATE_LIMITED, SERVER_ERROR, NETWORK, BLOCKED, SOFT_BLOCK}
BREAKER_BAD = {BLOCKED, SOFT_BLOCK}

# Markers of interstitial / challenge pages served with a 200 or 403.
CHALLENGE_MARKERS = re.compile(
    r"(cf-chl|challenge-platform|just a moment\.\.\.|attention required|"
    r"captcha|are you a robot|verify you are human|access denied|request blocked|"
    r"px-captcha|_incapsula_resource|datadome)",
    re.I,
)


def classify_status(status: int | None, body: str, headers: dict | None = None) -> str | None:
    """Outcome from the transport layer alone, or None if the page should go on to parsing."""
    if status is None:
        return NETWORK
    if status == 429 or (status == 503 and headers and "retry-after" in headers):
        return RATE_LIMITED
    if status in (401, 403):
        return BLOCKED
    if status in (404, 410):
        return NOT_FOUND
    if status >= 500:
        return SERVER_ERROR
    # A small page that looks like a challenge is a block even with status 200.
    if len(body) < 50_000 and CHALLENGE_MARKERS.search(body[:20_000]):
        return BLOCKED
    return None


def retry_after_seconds(headers: dict | None, default: float) -> float:
    if not headers:
        return default
    v = headers.get("retry-after")
    try:
        return max(0.0, float(v)) if v is not None else default
    except ValueError:
        return default
