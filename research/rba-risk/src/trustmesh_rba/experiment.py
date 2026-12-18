"""Train and evaluate a temporal RBA account-takeover classifier."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score, confusion_matrix, f1_score, precision_score,
    precision_recall_curve, recall_score, roc_auc_score,
)

from trustmesh_rba.features import CATEGORICAL, FEATURES, TARGET, build_features


def choose_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> float:
    """Choose an F1-maximizing threshold on validation data in O(n log n)."""
    precision, recall, thresholds = precision_recall_curve(y_true, probabilities)
    if thresholds.size == 0:
        return 0.5
    denominator = precision[:-1] + recall[:-1]
    f1 = np.divide(
        2.0 * precision[:-1] * recall[:-1],
        denominator,
        out=np.zeros_like(denominator),
        where=denominator != 0,
    )
    return float(thresholds[int(np.argmax(f1))])


def _metrics(y_true: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict:
    predicted = (probabilities >= threshold).astype("int8")
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    return {
        "records": int(len(y_true)),
        "positive_prevalence": float(np.mean(y_true)),
        "threshold": float(threshold),
        "precision": float(precision_score(y_true, predicted, zero_division=0)),
        "recall": float(recall_score(y_true, predicted, zero_division=0)),
        "f1": float(f1_score(y_true, predicted, zero_division=0)),
        "specificity": float(tn / (tn + fp)) if tn + fp else 0.0,
        "pr_auc": float(average_precision_score(y_true, probabilities)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if len(np.unique(y_true)) == 2 else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def run(csv_path: str, output: str, model_output: str, iterations: int = 800) -> dict:
    try:
        from catboost import CatBoostClassifier
    except ImportError as exc:
        raise RuntimeError('Install training dependencies: pip install -e ".[train]"') from exc

    raw = pd.read_csv(csv_path)
    featured = build_features(raw)
    n = len(featured)
    if n < 100:
        raise ValueError("at least 100 records are required for a temporal benchmark")
    train_end, validation_end = int(n * 0.70), int(n * 0.85)
    train = featured.iloc[:train_end]
    validation = featured.iloc[train_end:validation_end]
    test = featured.iloc[validation_end:]

    y_train = train[TARGET].astype("int8").to_numpy()
    y_validation = validation[TARGET].astype("int8").to_numpy()
    y_test = test[TARGET].astype("int8").to_numpy()
    if len(np.unique(y_train)) != 2 or len(np.unique(y_validation)) != 2:
        raise ValueError("train and validation partitions must each contain both target classes")

    model = CatBoostClassifier(
        iterations=iterations, depth=8, learning_rate=0.08,
        loss_function="Logloss", eval_metric="PRAUC",
        auto_class_weights="Balanced", random_seed=42,
        verbose=100, allow_writing_files=False,
    )
    model.fit(
        train[FEATURES], y_train,
        cat_features=CATEGORICAL,
        eval_set=(validation[FEATURES], y_validation),
        early_stopping_rounds=80,
        verbose=100,
    )

    validation_probabilities = model.predict_proba(validation[FEATURES])[:, 1]
    threshold = choose_threshold(y_validation, validation_probabilities)
    test_probabilities = model.predict_proba(test[FEATURES])[:, 1]
    report = {
        "dataset": "das-group/rba-dataset",
        "dataset_warning": "Entirely synthesized features; research benchmark only, not production evidence.",
        "target": TARGET,
        "excluded_predictors": ["User ID", "Login Successful", "IP Address", "User Agent String"],
        "temporal_split": {
            "train": int(len(train)), "validation": int(len(validation)), "test": int(len(test)),
            "ratios": [0.70, 0.15, 0.15],
        },
        "model": "CatBoostClassifier",
        "best_iteration": int(model.get_best_iteration()),
        "threshold_selection": "F1 maximization on validation partition only",
        "validation": _metrics(y_validation, validation_probabilities, threshold),
        "test": _metrics(y_test, test_probabilities, threshold),
        "features": FEATURES,
        "limitations": [
            "The official RBA feature values are entirely synthesized.",
            "Results do not establish real-world account-takeover detection performance.",
            "Is Attack IP must be ablated in a separate experiment.",
            "No Android attestation, SIM-swap, or replay-protection evidence is represented.",
            "The model is not authorized to grant or deny access.",
        ],
    }
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path(model_output).parent.mkdir(parents=True, exist_ok=True)
    model.save_model(model_output)
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True)
    parser.add_argument("--output", default="artifacts/rba-report.json")
    parser.add_argument("--model-output", default="artifacts/rba-catboost.cbm")
    parser.add_argument("--iterations", type=int, default=800)
    args = parser.parse_args()
    print(json.dumps(run(args.csv, args.output, args.model_output, args.iterations), indent=2))


if __name__ == "__main__":
    main()
