import numpy as np
import pytest

from trustmesh_risk.thresholding import RobustMADThreshold


def test_threshold_fits_clean_validation_and_detects_large_score():
    threshold = RobustMADThreshold().fit(np.array([0.8, 0.9, 1.0, 1.1, 1.2]))
    result = threshold.predict(np.array([1.0, 2.0]))
    assert result.tolist() == [False, True]


def test_zero_mad_uses_percentile_fallback():
    threshold = RobustMADThreshold().fit(np.array([1.0, 1.0, 1.0, 2.0]))
    assert threshold.threshold_ is not None
    assert threshold.predict(np.array([1.0, 2.1])).tolist() == [False, True]


def test_rejects_empty_or_non_finite_calibration_scores():
    with pytest.raises(ValueError):
        RobustMADThreshold().fit(np.array([]))
    with pytest.raises(ValueError):
        RobustMADThreshold().fit(np.array([0.1, np.nan]))


def test_predict_requires_fit():
    with pytest.raises(RuntimeError):
        RobustMADThreshold().predict(np.array([1.0]))
