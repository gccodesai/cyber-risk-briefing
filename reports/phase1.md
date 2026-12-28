# Phase 1: does the data support the score?

Scanned 2026-12-28T17:22Z · KEV catalog 2026.12.23

- **Data gate:** 20 of 20 projects reach Medium confidence or better (needs 15): **pass**
- **Weight sensitivity:** at least 5 of the top 5 stay when any weight moves by 10 points (needs 4): **pass**

## Scores

| Project | Score | Band | Confidence | Range | Vulns | Exploit | Practices | Maint. | Release |
|---|---|---|---|---|---|---|---|---|---|
| Milvus | 62 | High | High | 62–62 | 100 | 48 | 62 | 0 | v3.0.8 |
| n8n | 57 | High | High | 57–57 | 100 | 50 | 33 | 0 | 2.50.20 |
| Open WebUI | 55 | High | High | 44–64 | 100 | 29 | ? | 0 | 0.14.3 |
| Chroma | 53 | High | High | 53–53 | 100 | 26 | 52 | 0 | 1.5.9 |
| Ollama | 51 | High | High | 41–61 | 89 | 33 | ? | 0 | v0.40.26 |
| AutoGen | 24 | Low | High | 24–24 | 3 | 0 | 40 | 100 | 0.7.5 |
| Qdrant | 22 | Low | High | 18–38 | 50 | 0 | ? | 0 | v1.21.0 |
| Langfuse | 18 | Low | High | 15–35 | 35 | 8 | ? | 0 | v4.106.0 |
| MLflow | 11 | Low | High | 11–11 | 3 | 0 | 51 | 0 | 3.19.0 |
| Gradio | 10 | Low | High | 10–10 | 3 | 0 | 46 | 0 | 6.34.0 |
| LangChain | 9 | Low | High | 9–9 | 0 | 0 | 46 | 0 | 1.7.1 |
| PyTorch | 9 | Low | High | 9–9 | 0 | 0 | 45 | 0 | 2.16.0 |
| LiteLLM | 8 | Low | High | 8–8 | 0 | 0 | 42 | 0 | 1.115.1 |
| Transformers | 8 | Low | High | 8–8 | 0 | 0 | 42 | 0 | 5.27.1 |
| Streamlit | 7 | Low | High | 7–7 | 3 | 0 | 28 | 0 | 1.69.0 |
| TensorFlow | 3 | Low | High | 3–3 | 0 | 0 | 14 | 0 | 2.22.1 |
| vLLM | 3 | Low | High | 3–23 | 7 | 1 | ? | 0 | 0.36.0 |
| ComfyUI | 1 | Low | High | 1–21 | 3 | 0 | ? | 0 | v0.50.0 |
| LlamaIndex | 1 | Low | High | 1–21 | 3 | 0 | ? | 0 | 0.14.26 |
| CrewAI | 0 | Low | High | 0–20 | 0 | 0 | ? | 0 | 1.15.56 |

## What the release installs, compared with everything in the repo

Vulnerabilities are critical/high/medium/low.

| Project | Repo: exact versions | Repo: vulns | Repo score | Release: deps | Release: vulns | Release score |
|---|---|---|---|---|---|---|
| Milvus | 403/422 | 0/5/12/3 | 48 | 291 | 3/6/14/0 | 62 |
| n8n | 3757/4258 | 2/58/44/10 | 56 | 1840 | 4/59/49/5 | 57 |
| Open WebUI | 1756/1756 | 11/67/73/32 | 81 | 243 | 3/13/6/0 | 55 |
| Chroma | 3057/3234 | 31/178/219/40 | 75 | 84 | 3/4/1/0 | 53 |
| Ollama | 958/958 | 11/68/56/16 | 81 | 85 | 1/6/1/1 | 51 |
| AutoGen | 1677/1677 | 4/91/63/18 | 79 | 11 | 0/0/1/0 | 24 |
| Qdrant | 998/1060 | 0/3/27/27 | 47 | 891 | 0/2/10/0 | 22 |
| Langfuse | 2759/2978 | 0/6/16/0 | 49 | 1491 | 0/2/5/0 | 18 |
| MLflow | 5328/5551 | 51/352/296/90 | 75 | 86 | 0/0/1/0 | 11 |
| Gradio | 1668/1852 | 14/131/102/45 | 75 | 52 | 0/0/1/0 | 10 |
| LangChain | 498/498 | 3/6/3/0 | 52 | 39 | 0/0/0/0 | 9 |
| PyTorch | 217/257 | 0/2/5/2 | 23 | 29 | 0/0/0/0 | 9 |
| LiteLLM | 2370/2467 | 8/45/78/32 | 58 | 61 | 0/0/0/0 | 8 |
| Transformers | 2/37 | 0/0/1/0 | ? | 33 | 0/0/0/0 | 8 |
| Streamlit | 1716/1895 | 0/0/2/1 | 8 | 34 | 0/0/1/0 | 7 |
| TensorFlow | 99/169 | 0/1/2/1 | 9 | 31 | 0/0/0/0 | 3 |
| vLLM | 1359/1463 | 1/15/42/31 | 51 | 200 | 0/0/2/1 | 3 |
| ComfyUI | 6/41 | 0/0/0/0 | ? | 107 | 0/0/1/0 | 1 |
| LlamaIndex | 3035/3083 | 39/302/254/59 | 81 | 71 | 0/0/1/0 | 1 |
| CrewAI | 543/653 | 10/36/28/25 | 62 | 64 | 0/0/0/0 | 0 |

## Weight sensitivity

Top 5: Milvus, n8n, Open WebUI, Chroma, Ollama

| Weight moved | Change | Top 5 kept |
|---|---|---|
| vulnerabilities | +10 | 5 |
| vulnerabilities | -10 | 5 |
| exploitation | +10 | 5 |
| exploitation | -10 | 5 |
| practices | +10 | 5 |
| practices | -10 | 5 |
| maintenance | +10 | 5 |
| maintenance | -10 | 5 |

## Collection problems

None.
