# Latest scan

Scanned 2026-12-31T01:51Z · KEV catalog 2026.12.30

- **Data gate:** 20 of 20 projects reach Medium confidence or better (needs 15): **pass**
- **Weight sensitivity:** at least 4 of the top 5 stay when any weight moves by 10 points (needs 4): **pass**

## Scores

| Project | Score | Band | Confidence | Vulns | Exploit | Practices | Maint. | Release | Notes |
|---|---|---|---|---|---|---|---|---|---|
| Open WebUI | 75 | Critical | High | 100 | 100 | 35 | 0 | 0.14.3 | practices: own scan |
| n8n | 58 | High | High | 100 | 54 | 33 | 0 | 2.50.22 |  |
| Chroma | 57 | High | High | 100 | 26 | 52 | 25 | 1.5.9 | 4 open in the project itself |
| AutoGen | 50 | High | High | 3 | 0 | 40 | 100 | 0.7.5 | archived |
| Milvus | 50 | High | High | 100 | 9 | 62 | 0 | v3.0.8 |  |
| Langfuse | 43 | Moderate | High | 100 | 16 | 15 | 0 | v4.107.0 | practices: own scan |
| Ollama | 10–51 | Unknown | High | 0 | 0 | 49 | 0 | v0.40.26 | practices: own scan, 9 unconfirmed flaws, so a range |
| Qdrant | 20 | Low | High | 26 | 0 | 57 | 0 | v1.21.0 | practices: own scan |
| ComfyUI | 12 | Low | High | 3 | 0 | 54 | 0 | v0.50.0 | practices: own scan |
| PyTorch | 12 | Low | High | 0 | 0 | 58 | 0 | 2.16.0 | practices: own scan |
| MLflow | 11 | Low | High | 3 | 0 | 51 | 0 | 3.19.0 |  |
| Gradio | 10 | Low | High | 3 | 0 | 46 | 0 | 6.34.0 |  |
| LangChain | 10 | Low | High | 0 | 0 | 48 | 0 | 1.7.1 |  |
| LiteLLM | 10 | Low | High | 0 | 0 | 49 | 0 | 1.116.0 |  |
| vLLM | 10 | Low | High | 7 | 1 | 38 | 0 | 0.36.0 | practices: own scan |
| CrewAI | 8 | Low | High | 0 | 0 | 42 | 0 | 1.15.56 | practices: own scan |
| LlamaIndex | 8 | Low | High | 3 | 0 | 35 | 0 | 0.14.26 | practices: own scan |
| Transformers | 8 | Low | High | 0 | 0 | 42 | 0 | 5.27.1 |  |
| Streamlit | 7 | Low | High | 3 | 0 | 28 | 0 | 1.69.0 |  |
| TensorFlow | 3 | Low | High | 0 | 0 | 15 | 0 | 2.22.1 |  |

## Flaws left out of the score

The Go database marks every version as affected, but GitHub's advisory gives a range that excludes this release. *Fixed* means a fix is listed; *unconfirmed* means none is, so the project gets a range instead of a score.

| Project | Flaw | Status |
|---|---|---|
| Ollama | [CVE-2025-51471](https://osv.dev/vulnerability/GO-2025-3824) | unconfirmed |
| Ollama | [CVE-2025-0317](https://osv.dev/vulnerability/GO-2025-3559) | unconfirmed |
| Ollama | [CVE-2026-7020](https://osv.dev/vulnerability/GO-2026-5750) | unconfirmed |
| Ollama | [CVE-2024-12055](https://osv.dev/vulnerability/GO-2025-3558) | unconfirmed |
| Ollama | [CVE-2025-63389](https://osv.dev/vulnerability/GO-2025-4251) | unconfirmed |
| Ollama | [CVE-2025-0315](https://osv.dev/vulnerability/GO-2025-3557) | unconfirmed |
| Ollama | [CVE-2025-0312](https://osv.dev/vulnerability/GO-2025-3582) | unconfirmed |
| Ollama | [CVE-2024-8063](https://osv.dev/vulnerability/GO-2025-3689) | unconfirmed |
| Ollama | [CVE-2025-1975](https://osv.dev/vulnerability/GO-2025-3695) | unconfirmed |
| Milvus | [CVE-2026-26190](https://osv.dev/vulnerability/GO-2026-4481) | fixed |
| Milvus | [CVE-2025-64513](https://osv.dev/vulnerability/GO-2025-4114) | fixed |

## What the release installs, compared with everything in the repo

Vulnerabilities are critical/high/medium/low.

| Project | Repo: exact versions | Repo: vulns | Repo score | Release: deps | Release: vulns | Release score |
|---|---|---|---|---|---|---|
| Open WebUI | 1756/1756 | 12/72/80/37 | 75 | 243 | 4/13/6/0 | 75 |
| n8n | 3748/4248 | 2/62/56/16 | 57 | 1843 | 4/64/58/10 | 58 |
| Chroma | 3057/3234 | 31/186/217/45 | 78 | 84 | 3/4/1/0 | 57 |
| AutoGen | 1677/1677 | 4/96/65/19 | 79 | 11 | 0/0/1/0 | 50 |
| Milvus | 403/422 | 1/5/13/3 | 77 | 290 | 1/6/12/0 | 50 |
| Langfuse | 2758/2976 | 0/11/18/1 | 43 | 1489 | 0/7/11/4 | 43 |
| Ollama | 306/306 | 0/0/0/0 | 10 | 84 | 0/0/0/0 | ? |
| Qdrant | 998/1060 | 0/3/19/27 | 49 | 891 | 0/2/2/0 | 20 |
| ComfyUI | 6/41 | 0/0/0/0 | ? | 107 | 0/0/1/0 | 12 |
| PyTorch | 217/257 | 0/4/8/4 | 38 | 29 | 0/0/0/0 | 12 |
| MLflow | 5342/5565 | 51/365/317/99 | 75 | 86 | 0/0/1/0 | 11 |
| Gradio | 1668/1852 | 14/136/110/50 | 75 | 52 | 0/0/1/0 | 10 |
| LangChain | 498/498 | 3/6/3/0 | 53 | 39 | 0/0/0/0 | 10 |
| LiteLLM | 2388/2486 | 9/50/76/34 | 75 | 61 | 0/0/0/0 | 10 |
| vLLM | 1344/1448 | 2/13/14/28 | 75 | 200 | 0/0/2/1 | 10 |
| CrewAI | 543/653 | 11/36/28/25 | 75 | 64 | 0/0/0/0 | 8 |
| LlamaIndex | 3035/3083 | 40/303/254/59 | 75 | 71 | 0/0/1/0 | 8 |
| Transformers | 2/37 | 0/0/1/0 | ? | 33 | 0/0/0/0 | 8 |
| Streamlit | 1687/1863 | 0/2/6/2 | 21 | 34 | 0/0/1/0 | 7 |
| TensorFlow | 99/169 | 0/1/2/1 | 9 | 31 | 0/0/0/0 | 3 |

## Weight sensitivity

Top 5: Open WebUI, n8n, Chroma, Milvus, AutoGen

| Weight moved | Change | Top 5 kept | Projects that change band |
|---|---|---|---|
| vulnerabilities | +10 | 4 | Langfuse |
| vulnerabilities | -10 | 5 | Milvus |
| exploitation | +10 | 5 | Milvus |
| exploitation | -10 | 5 | none |
| practices | +10 | 5 | Qdrant |
| practices | -10 | 5 | Milvus |
| maintenance | +10 | 5 | Milvus |
| maintenance | -10 | 5 | none |

## Collection problems

None.
