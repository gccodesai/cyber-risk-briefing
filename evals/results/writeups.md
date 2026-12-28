# Write-up evals

Run 2026-12-28 19:22 UTC, 30 of 30 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 19/30 |
| Accepted after one correction | 6/30 |
| Rule-written text shown instead | 5/30 |
| Subtle planted errors caught by the reviewer | 19/20 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3-flash-preview | openai/gpt-oss-120b | 10 |
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 15 |

## Why drafts were rejected

- ComfyUI: summary doesn't have exactly 3 sentences
- Gradio: summary doesn't have exactly 3 sentences
- Gradio: uses the number 'two', which isn't in the findings
- Gradio: says 2 packages, which doesn't match the findings
- Gradio: suggests a fix for R1, but none exists
- Transformers: summary doesn't have exactly 3 sentences
- Transformers: uses the number 'three', which isn't in the findings
- LangChain: isn't valid JSON
- LangChain: isn't valid JSON
- AutoGen: summary doesn't have exactly 3 sentences
- AutoGen: summary doesn't have exactly 3 sentences
- Milvus: unsupported: "Watch for a new project release that includes the fixed version of the encryption library." (Findings indicate that a fix for the R3 vulnerability already exists (with_fix: 4, fix: "all"), so the briefing incorrectly suggests that a fix is not yet available.)
- n8n: summary doesn't have exactly 3 sentences
- n8n: summary doesn't have exactly 3 sentences
- PyTorch: summary doesn't have exactly 3 sentences
- PyTorch: summary doesn't have exactly 3 sentences
- Exploited App: unsupported: "This rating is driven by five total flaws including two critical issues that are already being exploited." (Findings indicate only one known exploited flaw (known_exploited=1), not two critical issues being exploited.)
- Partial Fix: uses the number 'three', which isn't in the findings
- Partial Fix: says 3 flaws, which doesn't match the findings
- Unsettled App: summary doesn't have exactly 3 sentences

## Planted errors the reviewer missed

- Milvus: invented event
