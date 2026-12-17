import pytest

from trustmesh_risk.metrics import binary_metrics


def test_binary_metrics_confusion_counts_and_rates():
    result = binary_metrics([0, 0, 1, 1], [0, 1, 1, 0])
    assert (result["tp"], result["tn"], result["fp"], result["fn"]) == (1, 1, 1, 1)
    assert result["precision"] == pytest.approx(0.5)
    assert result["recall"] == pytest.approx(0.5)
    assert result["specificity"] == pytest.approx(0.5)
    assert result["f1"] == pytest.approx(0.5)


def test_metrics_reject_mismatched_and_non_binary_labels():
    with pytest.raises(ValueError):
        binary_metrics([0, 1], [1])
    with pytest.raises(ValueError):
        binary_metrics([0, 2], [0, 1])
