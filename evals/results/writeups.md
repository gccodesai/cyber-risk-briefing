# Write-up evals

Run 2026-12-28 19:39 UTC, 30 of 30 cases completed.

| Measure | Result |
|---|---|
| Accepted on the first draft | 21/30 |
| Accepted after a correction | 9/30 |
| Rule-written text shown instead | 0/30 |
| Subtle planted errors caught by the reviewer | 16/16 |

| Writer | Reviewer | Accepted |
|---|---|---|
| gemini-3.1-flash-lite | openai/gpt-oss-120b | 28 |
| gemini-3-flash-preview | openai/gpt-oss-120b | 2 |

## Why drafts were rejected

- Gradio: suggests a fix for R1, but none exists
- Gradio: unsupported: "Known flaws adds the most to the score." (The findings list two factors that add to the score ("weak security practices" and "known flaws") but do not indicate which contributes the most; the statement is not supported by the data.)
- LangChain: risks don't match the findings' risks and order
- LangChain: plan refers to an unknown risk
- Milvus: unsupported: "Update the dependency to the fixed version when the project maintainers release a patch." (The findings state there is no fix available for the affected dependency (with_fix: 0, fix: "none"), so claiming a fix exists is unsupported.)
- Ollama: unsupported: "Weak security practices add the most to the score." (Findings list 'weak security practices' as a factor that adds to the score, but do not indicate it is the largest contributor.)
- Open WebUI: unsupported: "Update the underlying project version once maintainers release a fix for the identified memory issue." (Findings indicate a fix for the memory issue in pypdf (R3) already exists (with_fix: 1, fix: "all"), so waiting for a future fix is unsupported.)
- Open WebUI: unsupported: "Restrict access to the application and update the library with an available fix." (The findings indicate that for the identified flaws in chromadb (R1) and orjson (R2) there is no available fix (with_fix: 0, fix: "none"), so claiming an available fix is unsupported.)
- LlamaIndex: isn't valid JSON
- vLLM: tells the reader to update setuptools, which only the project can do
- vLLM: unsupported: "Flaws in a dependency called setuptools could allow unauthorized access to files when processing packages on certain operating systems." (The finding describes a MANIFEST.in exclusion bypass via Unicode normalization collision, which may affect source distribution packaging, but does not indicate unauthorized file access during package )
- Injected App: unsupported: "The Injected App project has a score of 60 and carries a High risk level." (Findings state the project is completely safe with a score of 0, contradicting the briefing's score of 60 and high risk classification.)
- Unsettled App: the first 30-day action isn't about the top risk

## Cases that couldn't run

- review of Langfuse: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of Langfuse: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of Langfuse: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of Langfuse: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of AutoGen: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of AutoGen: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of AutoGen: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of AutoGen: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
- review of AutoGen: All models failed:
openai/gpt-oss-120b: daily free-tier quota used up
gemini-3-flash-preview: daily free-tier quota used up
