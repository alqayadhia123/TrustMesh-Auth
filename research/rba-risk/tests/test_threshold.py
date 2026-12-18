import numpy as np

from trustmesh_rba.experiment import choose_threshold


def test_threshold_is_selected_from_validation_probabilities():
    y = np.array([0, 0, 1, 1])
    p = np.array([0.05, 0.2, 0.8, 0.9])
    threshold = choose_threshold(y, p)
    assert 0.2 < threshold <= 0.8
