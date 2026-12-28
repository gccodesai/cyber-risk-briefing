"""Small HTTP helper: JSON in and out, timeouts, retries with backoff."""
import json
import time
import urllib.error
import urllib.request

AGENT = "cyber-risk-briefing (github.com/gccodesai/cyber-risk-briefing)"


class NotFound(Exception):
    """The source answered, and it has no such record."""


def fetch(url, body=None, headers=None, tries=4, timeout=60):
    """Return (status, parsed JSON or None). Raises NotFound on 404."""
    data = json.dumps(body).encode() if body is not None else None
    head = {"User-Agent": AGENT, "Accept": "application/json", **(headers or {})}
    if data:
        head["Content-Type"] = "application/json"
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, data=data, headers=head)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw.strip() else None)
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise NotFound(url) from None
            retry = err.code == 429 or err.code >= 500
            if not retry or attempt == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == tries - 1:
                raise
        time.sleep(2 ** (attempt + 1))
