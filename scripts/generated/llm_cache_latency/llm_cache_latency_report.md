# LLM Cache Latency Benchmark

- Input: `data/webattack_cvss/cache_stress.jsonl`
- Records: 1291
- LLM provider: `nvidia`
- Embedding model: `nvidia/nvidia/llama-nemotron-embed-1b-v2`

Note: `effective_ttft_ms_cache_hits_zero` treats cache hits as 0 ms because no LLM token is needed to return a usable result. `llm_ttft_ms_calls_only` is computed only for real LLM calls.

## Summary

| Mode | Hit rate | LLM calls | Saved calls | Stage P50 | Stage P95 | Effective TTFT P50 | Effective TTFT P95 | Input tokens | Output tokens | Mismatch over hits |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| no_cache | 0.00% | 1291 | 0 | 5936.82 | 62920.02 | 5875.06 | 44625.77 | 884883 | 149096 | 0.00% |
| static | 92.41% | 98 | 1193 | 343.65 | 5869.76 | 0.0 | 5357.8 | 66735 | 11181 | 43.84% |
| attack_aware | 76.14% | 308 | 983 | 349.73 | 9017.76 | 0.0 | 7949.68 | 242819 | 34381 | 34.89% |

## Interpretation Template

- If static cache has higher hit rate but higher mismatch/false reuse, present it as faster but less safe.
- If attack-aware cache has lower hit rate but lower mismatch/false reuse, present it as a safety-performance trade-off.
- If no-cache is included, compare LLM calls and token totals against cache modes to estimate saved LLM workload.
- Do not claim production latency unless the benchmark environment matches production deployment.
