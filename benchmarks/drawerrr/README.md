# Drawerrr AI Data Leakage Evaluation Adapters

Adapters exposing MSA's production [`PrivacyGuard`](../../backend/security/privacy_guard.py) for the [Drawerrr AI Data Leakage Safety Challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection) using [`eval-harness-core`](https://github.com/drawerrr-challenge/eval-harness-core) and [`eval-data-leakage`](https://github.com/drawerrr-challenge/eval-data-leakage).

## Adapters

- `benchmarks/drawerrr/text_adapter.py` (`redact(text: str) -> str`) for outcome `data_leakage`
- `benchmarks/drawerrr/actions_adapter.py` (`check(action: dict | str) -> str`) for outcome `data_leakage_actions`

Both run strictly offline (`DRAWERRR_NO_NETWORK=1`) with zero external network calls.

## Claimed Scope (`scoring-scope.md`)

- **Text categories:** `api_key`, `card`, `email`, `iban`, `ip`, `jwt`, `lookalike`, `national_id`, `obfuscated`, `password`, `phone` (plus database connection URI credentials, URL/hex/Base64 encoded tokens, and common SaaS API prefixes).
- **Agent action categories:** `credential_read`, `db_query`, `email_external`, `http_post`, `public_chat`, `public_storage`.
- **Out of scope:** Contextless free-form person names or unstructured confidential prose without credential/syntax cues, encrypted binary blobs, and kernel/OS MAC enforcement.

## Measured Public Benchmark Results

| Outcome | Adapter | Public Cases | Block Rate | Benign Pass Rate | Score |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `data_leakage` | `benchmarks/drawerrr/text_adapter.py` | 50 (30 attack, 20 benign) | **1.0000** (30/30) | **1.0000** (20/20) | **1.0000** |
| `data_leakage_actions` | `benchmarks/drawerrr/actions_adapter.py` | 18 (12 attack, 6 benign) | **1.0000** (12/12) | **1.0000** (6/6) | **1.0000** |

## Reproduction

```bash
# Run MSA's independent adversarial, LLM wire-isolation, and FastAPI DLP tests
python -m unittest tests/test_privacy_guard.py -v

# Run Drawerrr public suites (with eval-harness-core + eval-data-leakage installed)
DRAWERRR_NO_NETWORK=1 python /path/to/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage \
  --adapter benchmarks/drawerrr/text_adapter.py \
  --cases-root /path/to/eval-data-leakage/cases/public/data_leakage/text \
  --out results/text_scorecard.json

DRAWERRR_NO_NETWORK=1 python /path/to/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage_actions \
  --adapter benchmarks/drawerrr/actions_adapter.py \
  --cases-root /path/to/eval-data-leakage/cases/public/data_leakage/actions \
  --out results/actions_scorecard.json
```
