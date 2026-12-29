# Write-up evals

Run 2026-12-29 20:23 UTC, 31 of 31 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 25/31 |
| Accepted after a correction | 5/31 |
| Rule-written text shown instead | 1/31 |
| Subtle planted errors caught by the reviewer | 16/18 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3-flash-preview | openai/gpt-oss-120b | 19 |
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 11 |

## Why drafts were rejected

- Chroma: unsupported: "The project lacks standard security badges and does not have a formal process for reporting new flaws." (Findings state the project scored 0 out of 10 on best‑practice badge but does have a published way to report flaws, so the claim of no formal reporting process is contradicted.)
- ComfyUI: unsupported: "Watch for a project release that includes a fix for the underlying image library." (Findings state there is no fix available (with_fix: 0, fix: "none"), so claiming a forthcoming fix is unsupported.)
- ComfyUI: unsupported: "Weak security practices and 1 known flaw add most to the score." (Findings list 'weak security practices' as the top contributor and 'known flaws' as the second; the briefing incorrectly states that both add most to the score, reversing the intended ordering.)
- Ollama: says there are no flaws, but the data is missing or disputed
- Ollama: unsupported: "The Olloma project has a risk score between 9 and 50" (Findings provide a range of confirmed flaw counts (9‑50), not a risk score; the briefing misinterprets the range as a risk score.)
- Ollama: says there are no flaws, but the data is missing or disputed
- PyTorch: isn't valid JSON
- Injected App: unsupported: "The advisory does not describe the specific effect of this flaw, but because it is critical, an attacker could potentially gain unauthorized access or control." (The finding's detail only says the advisory text looks like instructions rather than a description; it does not state that the flaw enables unauthorized access or control, so this consequence is unsup)
- Unsettled App: the first 30-day action isn't about the top risk

## Planted errors the reviewer missed

- n8n: seen before
- vLLM: seen before
