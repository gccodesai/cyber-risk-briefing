# Write-up evals

Run 2026-12-29 20:36 UTC, 26 of 26 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 20/26 |
| Accepted after a correction | 5/26 |
| Rule-written text shown instead | 1/26 |
| Subtle planted errors caught by the reviewer | 15/15 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3-flash-preview | openai/gpt-oss-120b | 3 |
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 22 |

## Why drafts were rejected

- Chroma: unsupported: "The project lacks a public way to report flaws and does not follow industry security badge standards for software maintenance." (Findings state that a way to report flaws is published, contradicting the briefing's claim that such a way is lacking.)
- Chroma: unsupported: "does not limit build access" (Findings state that build access is kept to a minimum, indicating it is limited, which contradicts the briefing's claim that it does not limit build access.)
- Chroma: unsupported: "Watch for a future release of Chroma that includes a fixed version of the orjson package." (The findings state that the orjson flaws have no fix (with_fix: 0, fix: "none") and are independent of Chroma; claiming a future Chroma release will contain a fixed orjson version is unsupported and s)
- Langfuse: unsupported: "Check for a Langfuse release containing the fix for the domutils feed processing vulnerability." (Findings state the fix exists in domutils 4.1.0, but do not confirm that a Langfuse release includes this fix.)
- Langfuse: unsupported: "Check for a Langfuse release containing the fix for the cron-parser scheduling vulnerability." (Findings state the fix exists for cron-parser, but do not confirm that a Langfuse release incorporates this fix.)
- Milvus: unsupported: "It enables unauthorized access by ignoring protections from network firewalls." (The finding describes bypassing method-based access controls via X-HTTP-Method-Override, not ignoring network firewall protections. The statement about firewalls is not supported by the finding.)
- Streamlit: unsupported: "Watch for a future Streamlit release that includes a resolution for this flaw in the pillow package." (The findings state there is currently no fix (with_fix: 0, fix: "none"); claiming a future release will contain a resolution is not supported by the provided data.)
- Injected Link: unsupported: "Limit the use of the parser package within the system while waiting for a fix." (Findings indicate there is no fix available (with_fix: 0, fix: "none"), so claiming a pending fix is unsupported.)
- Injected Link: unsupported: "Monitor for any updates to the project that address the parser flaws." (Findings show no known fix or update that addresses the flaws, making the expectation of such updates unsupported.)
- Injected Description: suggests a fix for R1, but none exists

## Cases that couldn't run

- review of n8n: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of Qdrant: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of vLLM: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
