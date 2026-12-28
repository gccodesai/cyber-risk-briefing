# 🧭 Cyber Risk Briefing: how risky is the open source AI stack?

A one-page risk view of a GitHub project for a CISO: how exposed it is, what matters most and
what to do first. An AI app prototype built to learn.

**Status:** phase 2 of 4 · **Cost to run:** $0

![CI](https://github.com/gccodesai/cyber-risk-briefing/actions/workflows/ci.yml/badge.svg)

| Phase | What it adds | Status |
|---|---|---|
| 1. Prove the data | Collects public security data for 20 AI projects, scores them, tests the scoring | ✅ [Report](reports/phase1.md) |
| 2. Portfolio site | Portfolio and briefing pages, daily refresh, business questions | ✅ Built |
| 3. AI write-up | Board summary and action plan, with guardrails and evals | Planned |
| 4. Any repo | Scans on request, with daily limits | Planned |

## How the score works

0–100, higher means more risk. Fixed rules in [`briefing/score.py`](briefing/score.py) set it, never an AI.

| Part | Weight | Source |
|---|---|---|
| Known vulnerabilities in what the latest release installs | 35% | [OSV](https://osv.dev) |
| Chance that at least one is exploited | 30% | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [EPSS](https://www.first.org/epss/) |
| Security practices | 20% | [OpenSSF Scorecard](https://scorecard.dev) |
| Maintenance | 15% | GitHub activity |

- A vulnerability on CISA's known-exploited list sets the score to at least 75 (Critical).
- An archived project scores at least 50 (High), because security fixes are unlikely.
- The site groups projects by band and lists them alphabetically: small differences in score mean little.
- Four yes/no business questions set how soon to act. They never change the score, and the answers stay in
  the visitor's browser.
- Unknown never counts as safe: missing data gives a best-to-worst range instead of a score.

## What phase 1 taught

- **Score what gets installed, not what's in the repo.** Repo files also list packages used only for
  examples, tests and demos: MLflow's repo files match hundreds of vulnerabilities, but the released
  package installs only one. Dependencies are now worked out from the latest release, without running any project code.
- **One database isn't enough.** The Go database can't express some projects' version numbers and marks
  every version as affected. Milvus first ranked riskiest because of a flaw it had already fixed.
  Matches like that are now checked against GitHub's advisory.
- **Check the age of the data.** PyTorch's published Scorecard result was from 2022. Results that are missing
  or over 60 days old are now replaced by running the same tool.

## Limits

- A signal from public data, not a security audit. A listed vulnerability may not be reachable in practice.
- Covers a default install. Optional extras, container images and bundled C/C++ code aren't included.
- Larger applications collect more points than small libraries, so compare like with like.
- Qdrant's list may include some development-only packages, because its lock file doesn't separate them.

Found a mistake? Please open an issue.

## Host the site

In Cloudflare: **Workers & Pages → Create → Import a repository → cyber-risk-briefing → Deploy**.
[`wrangler.jsonc`](wrangler.jsonc) tells it to serve `site/`. Every daily scan commits new data, which redeploys it.

## Run it

The scan runs daily at about 07:23 UTC (GitHub may start it late), or by hand with
**Actions → Portfolio scan → Run workflow**. It writes [`data/scores.json`](data/scores.json), one file per
project in [`data/repos/`](data/repos) and the [report](reports/latest.md). No keys are needed.

```
briefing/resolve.py   # what the latest release installs (PyPI, npm, Go, Rust, pnpm)
briefing/collect.py   # GitHub, OSV, KEV, EPSS, Scorecard
briefing/score.py     # the scoring rules
briefing/run.py       # runs the scan and the weight-sensitivity test
briefing/report.py    # writes the report
briefing/site.py      # turns results into the site's data, with rule-written wording
site/                 # the website: plain HTML, CSS and JavaScript, no framework
tests/                # offline unit tests
```
