# TrustMesh RBA Risk Model — Research Stage 1

This is an isolated benchmark, not a production authentication component.

## Dataset and important limitation

Use the official **Login Data Set for Risk-Based Authentication**:
- Kaggle: https://www.kaggle.com/datasets/dasgroup/rba-dataset
- Official source and schema: https://github.com/das-group/rba-dataset
- Zenodo mirror: https://zenodo.org/records/6782156
- License: CC BY 4.0; cite Wiefling et al., ACM TOPS (2022), DOI: 10.1145/3546069.

The maintainers explicitly warn that the feature values are **entirely synthesized** and must not be used in productive systems. The dataset is suitable for reproducible research and algorithm benchmarking only. It is not real-world ground truth for TrustMesh users.

## Label and leakage controls

Target: `Is Account Takeover`.

Excluded from predictors:
- `Login Successful`: authentication outcome, unavailable for a pre-authentication decision.
- `User ID`: account identifier; used only to derive strictly historical per-user features.
- Raw IP and raw user-agent strings: excluded from model input.

`Is Attack IP` is retained as an explicitly identified threat-intelligence feature because it is available at decision time in the dataset definition. Report an ablation without it before drawing conclusions.

Historical features are calculated after chronological sorting and use only prior events for each user:
- prior login count
- seconds since previous login
- first-seen country, device type, and ASN indicators

## Method

- Chronological 70/15/15 train/validation/test split.
- CatBoost classifier with categorical features.
- Training only on the train partition.
- Select decision threshold on validation data only (F1-maximizing threshold); test is evaluated once.
- Report PR-AUC, ROC-AUC, precision, recall, F1, specificity, confusion matrix, and prevalence.
- No random row split and no oversampling across the temporal boundary.

The source dataset is large (over 33 million events). Run on a machine with sufficient RAM. Do not commit the CSV, credentials, model files, or row-level derived data.

## Install and run

```bash
python -m pip install -e ".[dev,train]"
pytest
python -m trustmesh_rba.experiment --csv /absolute/path/to/rba-dataset.csv --output artifacts/rba-report.json --model-output artifacts/rba-catboost.cbm
```

The CSV header must match the official source schema. The run writes aggregate metrics and a local model artifact only.

## Safety boundary

This benchmark cannot establish Android Key Attestation, TEE/StrongBox, Play Integrity, SIM-swap, or replay-protection effectiveness. It must never grant access. Any future integration can only contribute a risk signal to the server-side policy engine, subject to independent validation, privacy review, calibration, drift testing, and human approval.
