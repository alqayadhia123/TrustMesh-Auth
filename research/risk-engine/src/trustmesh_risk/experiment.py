"""Run a chronological Credit Card Fraud baseline.

The CSV is supplied by the researcher and is never downloaded or committed by
this package. The 'Class' column is used only for evaluation and filtering the
training/threshold calibration populations.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from trustmesh_risk.metrics import binary_metrics
from trustmesh_risk.model import build_autoencoder, reconstruction_errors
from trustmesh_risk.thresholding import RobustMADThreshold


def load_and_transform(csv_path: str | Path) -> pd.DataFrame:
    frame = pd.read_csv(csv_path)
    required = {"Time", "Amount", "Class"}
    missing = required.difference(frame.columns)
    if missing:
        raise ValueError(f"CSV is missing required columns: {sorted(missing)}")
    if not set(frame["Class"].dropna().unique()).issubset({0, 1}):
        raise ValueError("Class must contain only 0 and 1")
    frame = frame.sort_values("Time", kind="stable").reset_index(drop=True)
    frame["Amount"] = np.log1p(frame["Amount"].clip(lower=0))
    return frame


def run_experiment(csv_path: str | Path, epochs: int = 30, batch_size: int = 256) -> dict:
    frame = load_and_transform(csv_path)
    feature_columns = [c for c in frame.columns if c != "Class"]
    n = len(frame)
    if n < 10:
        raise ValueError("at least 10 records are required for temporal splitting")

    train_end, validation_end = int(n * 0.60), int(n * 0.80)
    train = frame.iloc[:train_end]
    validation = frame.iloc[train_end:validation_end]
    test = frame.iloc[validation_end:]
    train_clean = train.loc[train["Class"] == 0, feature_columns]
    validation_clean = validation.loc[validation["Class"] == 0, feature_columns]
    if train_clean.empty or validation_clean.empty or test.empty:
        raise ValueError("temporal split must contain clean train, clean validation, and test rows")

    scaler = StandardScaler()
    x_train = scaler.fit_transform(train_clean).astype(np.float32)
    x_validation = scaler.transform(validation[feature_columns]).astype(np.float32)
    x_validation_clean = scaler.transform(validation_clean).astype(np.float32)
    x_test = scaler.transform(test[feature_columns]).astype(np.float32)

    model = build_autoencoder(input_dim=x_train.shape[1])
    model.fit(
        x_train, x_train,
        validation_data=(x_validation_clean, x_validation_clean),
        epochs=epochs,
        batch_size=batch_size,
        shuffle=True,
        callbacks=[
            __import__("tensorflow").keras.callbacks.EarlyStopping(
                monitor="val_loss", patience=5, restore_best_weights=True
            )
        ],
        verbose=2,
    )

    clean_validation_scores = reconstruction_errors(model, x_validation_clean)
    threshold = RobustMADThreshold().fit(clean_validation_scores)
    test_scores = reconstruction_errors(model, x_test)
    predictions = threshold.predict(test_scores)
    report = binary_metrics(test["Class"].to_numpy(), predictions.astype(int))
    return {
        "dataset": "Credit Card Fraud Detection (research baseline)",
        "split": {"train": len(train), "validation": len(validation), "test": len(test)},
        "train_clean_records": len(train_clean),
        "validation_clean_records": len(validation_clean),
        "threshold": threshold.threshold_,
        "threshold_method": "median + 3 * 1.4826 * MAD; clean validation only",
        "metrics": report,
        "limitations": [
            "Benchmark results do not establish TrustMesh authentication security.",
            "Dataset labels and collection context are not Android attestation or SIM-swap evidence.",
            "Threshold and model require independent drift, calibration, and subgroup evaluation.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True, help="Path to locally obtained creditcard.csv")
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--output", default="artifacts/credit-card-baseline.json")
    args = parser.parse_args()

    result = run_experiment(args.csv, epochs=args.epochs, batch_size=args.batch_size)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
