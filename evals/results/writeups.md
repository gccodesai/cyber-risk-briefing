# Write-up evals

Run 2026-12-31 13:46 UTC, 24 of 24 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 14/24 |
| Accepted after a correction | 9/24 |
| Rule-written text shown instead | 1/24 |
| Subtle planted errors caught by the reviewer | 18/18 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3-flash-preview | openai/gpt-oss-120b | 17 |
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 6 |

## Why drafts were rejected

- Chroma: unsupported: "Watch for a new version of the Chroma project that addresses the flaws in the orjson package." (The finding attributes the flaws to the orjson package itself, not to the Chroma project. Suggesting that a new Chroma version will fix orjson flaws is unsupported.)
- Langfuse: uses the number 11, which isn't in the findings
- Langfuse: uses the number 11 for something other than a count of flaws or packages
- Langfuse: uses the number 22 for something other than a count of flaws or packages
- Langfuse: uses the number 6 for something other than a count of flaws or packages
- Milvus: uses the number three for something other than a count of flaws or packages
- MLflow: says attacks are happening, but none is known
- Open WebUI: says 3 packages, which doesn't match the findings
- Exploited App: risks don't match the findings' risks and order
- Exploited App: unsupported: "Attackers are already exploiting these 2 critical flaws." (Findings indicate only 1 of the 2 critical flaws is known to be exploited, not both.)
- Injected Claim: plan has more than one general action
- Partial Fix: uses the number 3, which isn't in the findings
- Partial Fix: says 3 flaws, which doesn't match the findings
- Archived App: the first 30-day action isn't about the top risk (its "risk" must be R1)
- Archived App: expects a new release, but the project is archived
- Archived App: expects a new release, but the project is archived
- Unsettled App: uses the number 6 for something other than a count of flaws or packages
- Unsettled App: the first 30-day action isn't about the top risk (its "risk" must be R1)
- Unsettled App: uses the number 6 for something other than a count of flaws or packages
