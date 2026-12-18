"""Leakage-aware feature engineering for the official synthesized RBA dataset."""
from __future__ import annotations

import numpy as np
import pandas as pd

TARGET = "Is Account Takeover"
REQUIRED = {
    "User ID", "Login Timestamp", "Country", "ASN", "Device Type",
    "OS Name and Version", "Browser Name and Version",
    "Round-Trip Time [ms]", "Is Attack IP", TARGET,
}
CATEGORICAL = [
    "Country", "ASN", "Device Type", "OS Name and Version",
    "Browser Name and Version",
]
NUMERIC = [
    "login_hour", "login_dayofweek", "rtt_log1p", "is_attack_ip",
    "user_prior_logins", "seconds_since_previous_login",
    "is_first_country_for_user", "is_first_device_for_user",
    "is_first_asn_for_user",
]
FEATURES = CATEGORICAL + NUMERIC


def build_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Build current-event and strictly-past user-history features.

    Input rows are sorted by the official Unix Login Timestamp. User ID is
    never emitted as a predictor. The target and post-authentication outcome
    fields are never emitted as predictors.
    """
    missing = REQUIRED.difference(frame.columns)
    if missing:
        raise ValueError(f"missing required RBA columns: {sorted(missing)}")

    data = frame.copy()
    data["Login Timestamp"] = pd.to_numeric(data["Login Timestamp"], errors="raise")
    data = data.sort_values("Login Timestamp", kind="stable").reset_index(drop=True)
    ts = pd.to_datetime(data["Login Timestamp"], unit="s", utc=True, errors="coerce")
    if ts.isna().any():
        raise ValueError("Login Timestamp contains invalid Unix timestamps")

    grouped = data.groupby("User ID", sort=False, observed=True)
    prior_count = grouped.cumcount()
    previous_ts = grouped["Login Timestamp"].shift(1)
    data["user_prior_logins"] = prior_count.astype("int32")
    data["seconds_since_previous_login"] = (
        data["Login Timestamp"] - previous_ts
    ).fillna(0).clip(lower=0).astype("float32")

    data["is_first_country_for_user"] = (
        data.groupby(["User ID", "Country"], sort=False, observed=True).cumcount().eq(0).astype("int8")
    )
    data["is_first_device_for_user"] = (
        data.groupby(["User ID", "Device Type"], sort=False, observed=True).cumcount().eq(0).astype("int8")
    )
    data["is_first_asn_for_user"] = (
        data.groupby(["User ID", "ASN"], sort=False, observed=True).cumcount().eq(0).astype("int8")
    )

    data["login_hour"] = ts.dt.hour.astype("int8")
    data["login_dayofweek"] = ts.dt.dayofweek.astype("int8")
    rtt = pd.to_numeric(data["Round-Trip Time [ms]"], errors="coerce").fillna(0).clip(lower=0)
    data["rtt_log1p"] = np.log1p(rtt).astype("float32")
    data["is_attack_ip"] = data["Is Attack IP"].astype("int8")

    for column in CATEGORICAL:
        data[column] = data[column].fillna("__MISSING__").astype(str)

    return data[FEATURES + [TARGET]].copy()
