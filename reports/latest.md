# Latest scan

Scanned 2026-12-28T19:55Z · KEV catalog 2026.12.28

- **Data gate:** 19 of 20 projects reach Medium confidence or better (needs 15): **pass**
- **Weight sensitivity:** at least 4 of the top 5 stay when any weight moves by 10 points (needs 4): **pass**

## Scores

| Project | Score | Band | Confidence | Vulns | Exploit | Practices | Maint. | Release | Notes |
|---|---|---|---|---|---|---|---|---|---|
| Chroma | 53 | High | High | 100 | 26 | 52 | 0 | 1.5.9 | 4 open in the project itself |
| Milvus | 51 | High | High | 100 | 11 | 62 | 0 | v3.0.8 |  |
| Open WebUI | 51 | High | High | 100 | 29 | 35 | 0 | 0.14.3 | practices: own scan |
| AutoGen | 50 | High | High | 3 | 0 | 40 | 100 | 0.7.5 | archived |
| n8n | 7–72 | Unknown | Low | ? | ? | 33 | 0 | ? |  |
| Ollama | 10–51 | Unknown | High | 0 | 0 | 49 | 0 | v0.40.26 | practices: own scan, 9 unconfirmed flaws, so a range |
| Qdrant | 20 | Low | High | 26 | 0 | 57 | 0 | v1.21.0 | practices: own scan |
| Langfuse | 18 | Low | High | 35 | 8 | 15 | 0 | v4.106.0 | practices: own scan |
| ComfyUI | 12 | Low | High | 3 | 0 | 54 | 0 | v0.50.0 | practices: own scan |
| PyTorch | 12 | Low | High | 0 | 0 | 58 | 0 | 2.16.0 | practices: own scan |
| MLflow | 11 | Low | High | 3 | 0 | 51 | 0 | 3.19.0 |  |
| Gradio | 10 | Low | High | 3 | 0 | 46 | 0 | 6.34.0 |  |
| LiteLLM | 10 | Low | High | 0 | 0 | 49 | 0 | 1.115.1 |  |
| vLLM | 10 | Low | High | 7 | 1 | 38 | 0 | 0.36.0 | practices: own scan |
| LangChain | 9 | Low | High | 0 | 0 | 46 | 0 | 1.7.1 |  |
| CrewAI | 8 | Low | High | 0 | 0 | 42 | 0 | 1.15.56 | practices: own scan |
| LlamaIndex | 8 | Low | High | 3 | 0 | 35 | 0 | 0.14.26 | practices: own scan |
| Transformers | 8 | Low | High | 0 | 0 | 42 | 0 | 5.27.1 |  |
| Streamlit | 7 | Low | High | 3 | 0 | 28 | 0 | 1.69.0 |  |
| TensorFlow | 3 | Low | High | 0 | 0 | 16 | 0 | 2.22.1 |  |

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
| Chroma | 3057/3234 | 31/178/207/40 | 75 | 84 | 3/4/1/0 | 53 |
| Milvus | 403/422 | 0/5/12/3 | 48 | 291 | 1/6/14/0 | 51 |
| Open WebUI | 1756/1756 | 11/67/72/32 | 75 | 243 | 3/13/6/0 | 51 |
| AutoGen | 1677/1677 | 4/91/63/18 | 79 | 11 | 0/0/1/0 | 50 |
| n8n | 3757/4258 | 2/58/44/10 | 56 | – | – | – |
| Ollama | 958/958 | 11/68/56/16 | 75 | 85 | 0/0/0/0 | ? |
| Qdrant | 998/1060 | 0/3/19/27 | 49 | 891 | 0/2/2/0 | 20 |
| Langfuse | 2759/2978 | 0/6/15/0 | 42 | 1491 | 0/2/5/0 | 18 |
| ComfyUI | 6/41 | 0/0/0/0 | ? | 107 | 0/0/1/0 | 12 |
| PyTorch | 217/257 | 0/2/5/2 | 26 | 29 | 0/0/0/0 | 12 |
| MLflow | 5328/5551 | 51/352/296/90 | 75 | 86 | 0/0/1/0 | 11 |
| Gradio | 1668/1852 | 14/131/102/45 | 75 | 52 | 0/0/1/0 | 10 |
| LiteLLM | 2370/2467 | 8/45/73/32 | 60 | 61 | 0/0/0/0 | 10 |
| vLLM | 1359/1463 | 1/15/38/31 | 49 | 200 | 0/0/2/1 | 10 |
| LangChain | 498/498 | 3/6/3/0 | 52 | 39 | 0/0/0/0 | 9 |
| CrewAI | 543/653 | 10/36/28/25 | 58 | 64 | 0/0/0/0 | 8 |
| LlamaIndex | 3035/3083 | 39/302/254/59 | 75 | 71 | 0/0/1/0 | 8 |
| Transformers | 2/37 | 0/0/1/0 | ? | 33 | 0/0/0/0 | 8 |
| Streamlit | 1717/1896 | 0/0/2/1 | 8 | 34 | 0/0/1/0 | 7 |
| TensorFlow | 99/169 | 0/1/2/1 | 10 | 31 | 0/0/0/0 | 3 |

## Weight sensitivity

Top 5: Chroma, Open WebUI, Milvus, AutoGen, Qdrant

| Weight moved | Change | Top 5 kept | Projects that change band |
|---|---|---|---|
| vulnerabilities | +10 | 5 | none |
| vulnerabilities | -10 | 5 | Chroma, Milvus, Open WebUI |
| exploitation | +10 | 5 | Chroma, Milvus, Open WebUI |
| exploitation | -10 | 5 | none |
| practices | +10 | 5 | Open WebUI, Qdrant |
| practices | -10 | 4 | Milvus |
| maintenance | +10 | 5 | Chroma, Milvus, Open WebUI |
| maintenance | -10 | 5 | none |

## Collection problems

- n8n: release: RuntimeError: npm failed: rror notarget No matching version found for @aws-sdk/core@^3.982.3.
npm error notarget In most cases you or one of your dependencies are requesting a package version
