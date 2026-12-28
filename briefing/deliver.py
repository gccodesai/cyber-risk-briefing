"""Send a finished scan to the website, signed with this workflow run's own GitHub identity."""
import json
import os
import urllib.request
from pathlib import Path

SITE = "https://cyber-risk-briefing.gccodesai.workers.dev/api/result"


def post(url, headers, body=None):
    data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "cyber-risk-briefing", **headers})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read())


def main():
    path = Path("result.json")
    page = json.loads(path.read_text()) if path.exists() else None  # no file = the scan failed
    token = post(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=cyber-risk-briefing",
                 {"Authorization": f"Bearer {os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']}"})["value"]
    print(post(SITE, {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
               {"repo": os.environ["REPO"], "id": os.environ["ID"], "page": page}))


if __name__ == "__main__":
    main()
