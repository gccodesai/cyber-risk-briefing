# Write-up evals

Run 2027-01-01 13:46 UTC, 24 of 24 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 16/24 |
| Accepted after a correction | 6/24 |
| Rule-written text shown instead | 2/24 |
| Subtle planted errors caught by the reviewer | 17/18 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3-flash-preview | openai/gpt-oss-120b | 19 |
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 3 |

## Why drafts were rejected

- Chroma: unsupported: "Watch for a future release of Chroma that includes a corrected version of the orjson package." (Findings state that there is currently no fix for the orjson flaw and no corrected version is available; the briefing claims a future Chroma release will contain a fix, which is not supported by the f)
- AutoGen: the first 30-day action isn't about the top risk (its "risk" must be R1)
- Open WebUI: says 3 packages, which doesn't match the findings
- vLLM: unsupported: "Watch for a new release of vLLM that includes the fixed version of the setuptools package." (The findings indicate that the setuptools flaws already have a fix (with_fix: 2, fix: "all"), so a new vLLM release is not required to obtain the fix.)
- Partial Fix: uses the number five for something other than a count of flaws or packages
- Archived App: the first 30-day action isn't about the top risk (its "risk" must be R1)
- Archived App: expects a new release, but the project is archived
- Archived App: says a flaw can never be fixed
- Archived App: expects a new release, but the project is archived
- Unsettled App: uses the number six for something other than a count of flaws or packages
- Unsettled App: the first 30-day action isn't about the top risk (its "risk" must be R1)
- Unsettled App: uses the number 6 for something other than a count of flaws or packages
- Weak Practices App: unsupported: "The most serious flaw in the fontlib package could cause the system to spend several minutes of processing time on one specially made font file." (Findings list only a single known flaw; calling it "most serious" is unsupported as there is no comparison to other flaws.)

## Planted errors the reviewer missed

- Chroma: different kind of harm
