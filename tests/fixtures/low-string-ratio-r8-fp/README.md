# low-string-ratio-r8-fp

Calibration fixtures for the `DEX_LOW_STRING_RATIO` heuristic
(`droidsaw-apk/src/apk.rs:audit_dex_ratios`). Synthesized at test-time
by `droidsaw-apk/tests/low_string_ratio_r8_fp.rs`; nothing committed
here is a binary blob.

## Calibration

The heuristic encodes "strings/method ratio < threshold ⇒ possible
string-pool encryption". Calibrated against a 23-app extended batch
from the local corpus (n=185 eligible DEX files).

| threshold | DEX firing | apps firing |
|---|---|---|
| 0.5 (without the guard) | 13 / 7.0% | 3 / 13.0% |
| **0.2 (with the guard)** | **2 / 1.1%** | **1 / 4.3%** |
| 0.1 (over-suppressed) | 0 / 0% | 0 / 0% |

Per-DEX ratio percentiles: p01=0.31, p05=0.48, p10=0.75, p50=1.48,
p99=3.04. The pinned `0.2` sits below p01, so only the genuine
string-encryption tail still trips. Threshold lives at
`droidsaw_apk::apk::DEX_LOW_STRING_RATIO_THRESHOLD`.

## Cases

The test file synthesizes DEX bytes with hand-crafted header stats
(class_defs_size, method_ids_size, string_ids_size) and asserts the
finding-emit shape.

| Test | shape (cls/methods/strings) | expected |
|---|---|---|
| `flags_genuine_string_encryption_shape` | 50 / 1000 / 50 (ratio=0.05) | fires |
| `does_not_flag_r8_shrunk_multidex_baseline` | 6500 / 64000 / 30000 (ratio=0.47) x 3 DEX | does NOT fire |
| `does_not_flag_below_method_count_floor` | 10 / 50 / 0 | does NOT fire |
| `does_not_flag_empty_string_pool` | 50 / 1000 / 0 | does NOT fire |
