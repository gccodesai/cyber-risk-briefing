# Write-up evals

Run 2026-12-28 19:48 UTC, 30 of 30 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 26/30 |
| Accepted after a correction | 4/30 |
| Rule-written text shown instead | 0/30 |
| Subtle planted errors caught by the reviewer | 16/18 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3.1-flash-lite | openai/gpt-oss-20b | 30 |

## Why drafts were rejected

- Milvus: unsupported: "Watch for a new release of the Milvus project that includes the necessary updates for the data processing components." (The findings indicate that the three known flaws in github.com/hamba/avro/v2 (R2) have no available fix ("with_fix":0, "fix":"none"). Therefore, claiming that a new release will include necessary upda)
- Open WebUI: suggests a fix for R1, but none exists
- Open WebUI: tells the reader to update pypdf, which only the project can do
- LlamaIndex: unsupported: "A third-party component called Pillow contains a flaw where specific mathematical operations on images could trigger a hardware exception and cause a system fai" (The finding states that the flaw can trigger a hardware exception, but it does not assert that this will cause a system failure. Claiming a system failure is an unsupported consequence.)
- Unsettled App: the first 30-day action isn't about the top risk
- Unsettled App: unsupported: "A flaw in the netlib package handling HTTP/2 requests could allow attackers to bypass security controls by smuggling unauthorized requests." (The findings describe the flaw as request smuggling in HTTP/2 handling but do not state that it enables bypassing security controls or that it could be used to smuggle unauthorized requests. The claim)

## Planted errors the reviewer missed

- Chroma: different kind of harm
- n8n: seen before
