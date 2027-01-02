# 🧭 Cyber Risk Briefing: how risky is the open source AI stack?

A one-page risk view of a GitHub project for a CISO: how exposed it is, what matters most and
what to do first. An AI app prototype built to learn.

**Live site:** [cyber-risk-briefing.gccodesai.workers.dev](https://cyber-risk-briefing.gccodesai.workers.dev/) · **Status:** phase 4 of 4 · **Cost to run:** $0

![CI](https://github.com/gccodesai/cyber-risk-briefing/actions/workflows/ci.yml/badge.svg)

| Phase | What it adds | Status |
|---|---|---|
| 1. Prove the data | Collects public security data for 20 AI projects, scores them, tests the scoring | ✅ [Report](reports/phase1.md) |
| 2. Portfolio site | Portfolio and briefing pages, daily refresh, business questions | ✅ [Live](https://cyber-risk-briefing.gccodesai.workers.dev/) |
| 3. AI write-up | Plain-language risk explanations and action plan, with guardrails and evals | Live since January 2, 2027 |
| 4. Any repo | Scans on request, with daily limits | ✅ Live |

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

## AI write-up

Fixed rules set the score and write the summary. The AI does the part rules can't: it reads each advisory and explains,
in plain language, what the flaw could do, then drafts a 30/60/90-day plan. Its text is published only after two checks:

1. **Fixed rules** ([`briefing/writeup.py`](briefing/writeup.py)): every number and flaw ID must be in the findings and mean the same thing, a flaw
   being exploited must be called that, and it can't claim attacks, fixes, costs, laws or safety that the findings don't show.
2. **A second model** from another provider looks for statements the findings don't support.

The first versions also had the AI write the summary. Every score looked good, but reading all the results showed it was vaguer
than the rules, sometimes wrong, and twice left out that a flaw was already being exploited. So its job got smaller.

A rejected draft gets up to two corrections. If those fail too, the page shows the rule-written version. Advisory text comes from
outsiders, so it is treated as data, and the evals include advisories that try to give the model instructions.

**Evals** ([`evals/`](evals)): every project with flaws to explain plus 11 difficult cases, and planted errors that test the checks themselves, including mistakes a real model made.

**How often it's wrong:** in the last test (January 1, 2027), reading every result found a mistake on 1 of 13 real project pages.
It said a flaw applied only on Windows when it depends on a setting. The second model caught 17 of 18 planted errors.
In the first set published (January 2, 2027), 2 of 13 had a small mistake and were replaced by the rule-written text.
New text publishes automatically once it passes both checks, so expect occasional mistakes. Each page says what AI wrote
and links to a way to report one. A write-up found to be wrong is listed in `data/held.json` and replaced by the rule-written text.

Run with **Actions → Write-up evals**. The write-ups need two free keys as repository secrets: `GEMINI_API_KEY` and `GROQ_API_KEY`.

## Scan any repo

```
visitor -> Cloudflare Worker: checks the name, that the repo is public, and the daily limits
        -> GitHub Actions, job 1: works out what the repo installs and scores it (no access to results or secrets)
        -> GitHub Actions, job 2: sends the result back, signed with GitHub's identity for this workflow
        -> Worker checks the signature, keeps the result for a week, and the page opens by itself
```

- **What it installs** comes from its PyPI or npm package, but only if that package links back to the repo, or from
  its Go, Rust, pnpm, npm or Python dependency file. If none works, it gets a range, not a guess
  ([`briefing/detect.py`](briefing/detect.py)).
- **Untrusted input:** project code is never run, links and options in requirements files are dropped, and the package
  tools never see a token.
- **Limits:** 3 new scans per visitor and 40 for the whole site each day, 5 at a time ([`worker/scans.js`](worker/scans.js)).
  Visitors are counted by a hash whose random key is deleted daily, never by their address.
- Requested scans use the rule-written text, so they can't use up the AI quota.

**To switch it on:** create a fine-grained GitHub token for this repository only, with **Actions: Read and write**, and add
it in Cloudflare under the Worker's **Settings → Variables and Secrets** as a secret named `GITHUB_TOKEN`. When the token
expires, requested scans stop and the daily scan falls back to GitHub's schedule, so replace it in time.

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
- Covers a default install. Optional extras, container images, bundled C/C++ code and the programming language
  itself aren't included.
- Larger applications collect more points than small libraries, so compare like with like.
- Qdrant's list may include some development-only packages, because its lock file doesn't separate them.

Found a mistake? Please open an issue.

## Host the site

In Cloudflare: **Workers & Pages → Create → Import a repository → cyber-risk-briefing → Deploy**.
[`wrangler.jsonc`](wrangler.jsonc) tells it to serve `site/`. Every daily scan commits new data, which redeploys it.
If new commits don't start a build, give the **Cloudflare Workers and Pages** GitHub app access to this repo
(GitHub **Settings → Applications → Installed GitHub Apps → Configure**).

## Run it

A Cloudflare timer starts the scan daily at 07:23 UTC, using the `GITHUB_TOKEN` secret. GitHub's own schedule is a backup
that skips itself if the day's scan is done. To run it by hand, use
**Actions → Portfolio scan → Run workflow**. It writes [`data/scores.json`](data/scores.json), one file per
project in [`data/repos/`](data/repos) and the [report](reports/latest.md). The scores need no keys.

```
briefing/resolve.py   # what the latest release installs (PyPI, npm, Go, Rust, pnpm)
briefing/collect.py   # GitHub, OSV, KEV, EPSS, Scorecard
briefing/score.py     # the scoring rules
briefing/detect.py    # the same for a repo nobody has set up by hand
briefing/request.py   # scans one requested repo; deliver.py sends the result
briefing/run.py       # runs the scan and the weight-sensitivity test
briefing/writeup.py   # AI write-up, its checks, and the rule-written version
briefing/report.py    # writes the report
briefing/site.py      # turns results into the site's data, with rule-written wording
site/                 # the website: plain HTML, CSS and JavaScript, no framework
worker/               # Cloudflare Worker: scan requests, daily limits, checking results
tests/                # offline unit tests
```
