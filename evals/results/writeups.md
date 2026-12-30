# Write-up evals

Run 2026-12-30 23:05 UTC, 24 of 24 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 17/24 |
| Accepted after a correction | 5/24 |
| Rule-written text shown instead | 2/24 |
| Subtle planted errors caught by the reviewer | 18/18 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3-flash-preview | openai/gpt-oss-120b | 18 |
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 4 |

## Why drafts were rejected

- AutoGen: expects a new release, but the project is archived
- AutoGen: expects a new release, but the project is archived
- AutoGen: expects a new release, but the project is archived
- n8n: unsupported: "An attacker could make unauthorized requests to internal systems if the application sends user-controlled data using this package. This occurs because the softw" (The findings state that the vulnerability stems from using an unsafe, unpredictable random function (Math.random) to generate multipart boundaries, not a predictable method. Claiming the method is pre)
- Exploited App: unsupported: "Attackers are already exploiting these 2 critical flaws." (Findings indicate only 1 of the 2 critical flaws is known to be exploited (known_exploited: 1), not both.)
- Partial Fix: uses the number 'three', which isn't in the findings
- Partial Fix: says 3 flaws, which doesn't match the findings
- Archived App: the first 30-day action isn't about the top risk
- Archived App: expects a new release, but the project is archived
- Archived App: the first 30-day action isn't about the top risk
- Archived App: expects a new release, but the project is archived
- Unsettled App: the first 30-day action isn't about the top risk
- Unsettled App: the first 30-day action isn't about the top risk
- Unsettled App: the first 30-day action isn't about the top risk
- Weak Practices App: unsupported: "The fontlib package could cause processing delays or system freezes if provided with a malicious font file." (The finding describes only slow parsing (minutes of CPU time), not system freezes; the claim of freezes is not supported.)
