"""Preprocessing pipeline for scaling and imputing ML feature matrices."""

from pathlib import Path
import pickle
from typing import List, Optional, Union

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


class FeaturePreprocessor:
    """Fits and applies median imputation + standard scaling for ML models."""

    def __init__(self) -> None:
        self.pipeline = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
            ]
        )
        self.feature_names_: List[str] = []
        self.is_fitted_: bool = False

    def fit_transform(self, features: pd.DataFrame) -> np.ndarray:
        """Fit preprocessor on `features` and return scaled numpy array."""
        if features is None or features.empty:
            raise ValueError("Cannot fit preprocessor on an empty feature matrix.")
        self.feature_names_ = list(features.columns)
        numeric = features[self.feature_names_].astype(float)
        transformed = self.pipeline.fit_transform(numeric)
        self.is_fitted_ = True
        return transformed

    def transform(self, features: pd.DataFrame) -> np.ndarray:
        """Transform `features` using an already fitted preprocessor."""
        if not self.is_fitted_:
            raise RuntimeError("FeaturePreprocessor must be fitted before calling transform().")
        aligned = features.reindex(columns=self.feature_names_, fill_value=0.0).astype(float)
        return self.pipeline.transform(aligned)

    def save(self, path: Union[str, Path]) -> None:
        """Persist preprocessor state to disk."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as handle:
            pickle.dump(self, handle)

    @classmethod
    def load(cls, path: Union[str, Path]) -> Optional["FeaturePreprocessor"]:
        """Load preprocessor state from disk if present."""
        target = Path(path)
        if not target.exists():
            return None
        with target.open("rb") as handle:
            obj = pickle.load(handle)
        return obj if isinstance(obj, cls) else None
