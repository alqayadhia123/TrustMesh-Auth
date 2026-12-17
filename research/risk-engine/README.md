# TrustMesh Risk Engine — Research Prototype

This directory is an isolated research component. It is **not** part of the
production authentication decision path and cannot override Android Key
Attestation, Play Integrity, replay controls, or server-side policy.

## Scope

- Train a dense Keras autoencoder on the clean training partition only.
- Split the supplied Credit Card Fraud CSV chronologically: 60% train, 20%
  validation, 20% test.
- Fit preprocessing on clean training rows only.
- Calibrate the anomaly threshold from clean validation reconstruction errors
  only. The mixed test partition is used once for evaluation.
- Report precision, recall, specificity, F1, and confusion counts.

This corrects a key evaluation risk in the referenced Kaggle notebook: selecting
a threshold from the mixed test set leaks test-distribution information.

## Install

From this directory:

```bash
python -m pip install -e ".[dev,experiment]"
pytest
```

TensorFlow is intentionally an optional, heavyweight dependency. The CI tests
exercise thresholding and metrics without installing TensorFlow.

## Dataset

Obtain the Credit Card Fraud Detection dataset directly from Kaggle under its
applicable terms. Place `creditcard.csv` outside Git, for example:

```bash
python -m trustmesh_risk.experiment --csv /absolute/path/creditcard.csv
```

Do not commit the dataset, derived row-level data, credentials, or model
artifacts. Record the dataset URL, retrieval date, license/terms, file hash,
feature schema, and preprocessing configuration in a separate experiment
manifest before publishing results.

## Methodological constraints

- `Class` is used only to identify clean training/calibration rows and evaluate
  the held-out test partition.
- `Time` controls chronological splitting; it is not randomly shuffled before
  partitioning.
- `Amount` uses `log1p`; remaining features are standardized using statistics
  fitted on clean training rows only. No row-wise `Normalizer` is applied.
- Reconstruction score is per-row mean squared error.
- The default robust threshold is median + 3 × 1.4826 × MAD. If MAD is zero,
  a documented upper-percentile fallback is used.
- This benchmark is not evidence of account-takeover detection, Android device
  integrity, SIM Swap detection, or StrongBox/TEE security.
- Before any integration, compare against Isolation Forest and supervised
  baselines, test temporal drift and calibration, and define false-positive
  cost with human review. The model must never autonomously grant access.

## Known limitations

The baseline is intentionally small. It does not yet include a complete
provenance manifest generator, repeated temporal folds, confidence intervals,
subgroup/fairness analysis, drift monitoring, or a production inference API.
