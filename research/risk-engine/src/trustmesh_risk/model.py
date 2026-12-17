"""Optional TensorFlow/Keras autoencoder used by the research experiment."""
from __future__ import annotations

import numpy as np


def build_autoencoder(input_dim: int, latent_dim: int = 4):
    """Build a compact dense autoencoder; TensorFlow is an optional dependency."""
    if input_dim < 1 or latent_dim < 1:
        raise ValueError("input_dim and latent_dim must be positive")
    try:
        from tensorflow import keras
        from tensorflow.keras import layers
    except ImportError as exc:
        raise RuntimeError(
            "TensorFlow is required for model training; install .[experiment]"
        ) from exc

    inputs = keras.Input(shape=(input_dim,), name="features")
    x = layers.Dense(16, activation="relu")(inputs)
    x = layers.Dense(8, activation="relu")(x)
    latent = layers.Dense(latent_dim, activation="relu", name="latent")(x)
    x = layers.Dense(8, activation="relu")(latent)
    x = layers.Dense(16, activation="relu")(x)
    outputs = layers.Dense(input_dim, activation="linear", name="reconstruction")(x)
    model = keras.Model(inputs, outputs, name="trustmesh_autoencoder")
    model.compile(optimizer=keras.optimizers.Adam(), loss="mse")
    return model


def reconstruction_errors(model, features: np.ndarray) -> np.ndarray:
    """Return per-record mean squared reconstruction error."""
    values = np.asarray(features, dtype=np.float32)
    reconstructed = model.predict(values, verbose=0)
    return np.mean(np.square(values - reconstructed), axis=1)
