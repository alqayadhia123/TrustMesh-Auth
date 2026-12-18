import pandas as pd

from trustmesh_rba.features import FEATURES, TARGET, build_features


def sample():
    return pd.DataFrame({
        "User ID": [10, 10, 20, 10],
        "Login Timestamp": [100, 300, 200, 400],
        "Country": ["YE", "SA", "YE", "YE"],
        "ASN": [1, 2, 1, 1],
        "Device Type": ["mobile", "mobile", "desktop", "mobile"],
        "OS Name and Version": ["Android", "Android", "Linux", "Android"],
        "Browser Name and Version": ["Chrome", "Chrome", "Firefox", "Chrome"],
        "Round-Trip Time [ms]": [50, 70, 60, 55],
        "Is Attack IP": [False, False, False, True],
        "Is Account Takeover": [False, True, False, False],
        "Login Successful": [True, False, True, True],
        "IP Address": ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"],
        "User Agent String": ["ua1", "ua1", "ua2", "ua1"],
    })


def test_feature_builder_uses_only_prior_user_history():
    result = build_features(sample())
    assert list(result.columns) == FEATURES + [TARGET]
    # User 10's second event is at t=300; the prior event was t=100.
    second = result.loc[2]
    assert second["user_prior_logins"] == 1
    assert second["seconds_since_previous_login"] == 200
    assert second["is_first_country_for_user"] == 1
    # User 10's third event repeats the first event's country and device.
    third = result.loc[3]
    assert third["user_prior_logins"] == 2
    assert third["is_first_country_for_user"] == 0
    assert third["is_first_device_for_user"] == 0


def test_no_identifier_or_post_auth_outcome_in_predictors():
    result = build_features(sample())
    assert "User ID" not in result.columns
    assert "Login Successful" not in result.columns
    assert "IP Address" not in result.columns
    assert "User Agent String" not in result.columns
