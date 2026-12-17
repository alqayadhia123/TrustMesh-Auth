"""Robust anomaly thresholding.

Fit this threshold ONLY on clean validation scores. Never calibrate it on the
mixed test set: doing so leaks test-distribution information into evaluation.
"""
from __future__ import annotations

from dataclasses import dataclass
import numpy as np


@dataclass(frozen=True)
class RobustMADThreshold:
    multiplier: float = 3.0
    zero_mad_percentile: float = 99.5
    epsilon: float = 1e-12
    threshold_: float | None = None
    median_: float | None = None
    mad_: float | None = None

    def fit(self, clean_validation_scores: np.ndarray) -> "RobustMADThreshold":
        scores = np.asarray(clean_validation_scores, dtype=float).reshape(-1)
        if scores.size == 0:
            raise ValueError("clean_validation_scores must not be empty")
        if not np.isfinite(scores).all():
            raise ValueError("scores must contain only finite values")
        if self.multiplier <= 0:
            raise ValueError("multiplier must be positive")
        if not 0 < self.zero_mad_percentile <= 100:
            raise ValueError("zero_mad_percentile must be in (0, 100]")

        median = float(np.median(scores))
        mad = float(np.median(np.abs(scores - median)))
        if mad > self.epsilon:
            threshold = median + self.multiplier * 1.4826 * mad
        else:
            threshold = float(np.percentile(scores, self.zero_mad_percentile))
            if threshold <= median:
                threshold = median + self.epsilon

        return RobustMADThreshold(
            multiplier=self.multiplier,
            zero_mad_percentile=self.zero_mad_percentile,
            epsilon=self.epsilon,
            threshold_=threshold,
            median_=median,
            mad_=mad,
        )

    def predict(self, scores: np.ndarray) -> np.ndarray:
        if self.threshold_ is None:
            raise RuntimeError("fit must be called before predict")
        values = np.asarray(scores, dtype=float)
        if not np.isfinite(values).all():
            raise ValueError("scores must contain only finite values")
        return values > self.threshold_
