# EXPERIMENT_LOG.md (draft)

> Research benchmark only — NOT production fraud validation. Does not replace Android Keystore attestation, TEE/StrongBox, biometrics, SIM swap checks, or backend authorization.

## Run metadata

- Generated: 2026-12-19T00:15:31.558Z
- Metric source: not loaded
- Validation status: not run
- Rows validated: 0

## Dataset

- Total rows: 31,269,264
- ATO cases: 141
- RTT missingness: 95.92% (non-ATO), 99.29% (140/141 ATO)

| Split | Rows | ATO | Note |
| --- | --- | --- | --- |
| Train | 518,379 | 86 | Sampled |
| Validation | 433,433 | 33 | Sampled |
| Test | 540,387 | 22 | 540,365 negatives |
| Future | 428,714 | 0 | Negative-only |

## Ablation design

| ID | Experiment | Feature set |
| --- | --- | --- |
| A | A_baseline_no_RTT_no_AttackIP | Behavioural + device signals only |
| B | B_with_AttackIP_no_RTT | Behavioural + is_attack_ip |
| C | C_with_RTT_presence_no_AttackIP | Behavioural + RTT missingness indicator |
| D | D_with_RTT_presence_and_AttackIP | Behavioural + RTT presence + is_attack_ip |
| E | E_with_raw_RTT_and_AttackIP | Behavioural + raw round-trip time + is_attack_ip |

`Login Successful` is excluded: it is post-authentication and leaks the outcome.

## Results

_No verified metric rows loaded. Import v2_results.csv to populate this section._

## Scope limits

- PR-AUC is reported on an artificially balanced / sampled evaluation set, so absolute values are not comparable to production prevalence.
- The Future partition is negative-only: it can only evidence false-positive behaviour, never recall or ATO coverage.
- Login Successful is excluded from the v2 ablation because it is post-authentication and leaks the outcome.
- A future_negative_count that does not match the audited partition size (428,714) is treated as UNVERIFIED.

## Required columns

`experiment_id`, `experiment_name`, `val_pr_auc`, `test_pr_auc`, `test_precision`, `test_recall`, `test_f1`, `tp`, `fp`, `fn`, `tn`, `test_positive_count`, `test_negative_count`, `future_fp`, `future_negative_count`, `future_fpr`
