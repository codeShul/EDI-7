"""Runtime ML inference wrapper for SecureMesh AI backend."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import joblib
import pandas as pd

logger = logging.getLogger("securemesh.ml")

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "ids_model.joblib"

LABEL_TO_ATTACK = {
    "Normal": "NORMAL",
    "DoS": "DOS",
    "Replay": "REPLAY",
    "Spoofing": "SPOOFING",
    "Rogue_Node": "ROGUE_NODE",
}


class MLIDSEngine:
    """Loads a saved scikit-learn IDS bundle and scores live telemetry vectors."""

    def __init__(self, model_path: Path | str = DEFAULT_MODEL_PATH):
        self.model_path = Path(model_path)
        bundle = joblib.load(self.model_path)
        self.model = bundle["model"]
        self.model_name: str = bundle.get("model_name", "ml_classifier")
        self.feature_names: list[str] = list(bundle["feature_names"])
        self.classes: list[str] = [str(c) for c in self.model.classes_]

    @classmethod
    def try_load(cls, model_path: Path | str = DEFAULT_MODEL_PATH) -> Optional["MLIDSEngine"]:
        path = Path(model_path)
        if not path.exists():
            logger.info("No trained ML model at %s — using rule-based engine", path)
            return None
        try:
            engine = cls(path)
            logger.info("Loaded ML IDS model '%s' from %s", engine.model_name, path)
            return engine
        except Exception:
            logger.exception("Failed to load ML IDS model from %s — falling back to rules", path)
            return None

    def predict(self, features: dict[str, float]) -> tuple[str, float]:
        """Return (ATTACK_TYPE_UPPER, confidence) for one telemetry feature dict."""
        row = pd.DataFrame([[float(features.get(name, 0.0)) for name in self.feature_names]],
                           columns=self.feature_names)
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(row)[0]
            best_idx = int(probs.argmax())
            raw_label = self.classes[best_idx]
            confidence = round(float(probs[best_idx]), 2)
        else:
            raw_label = str(self.model.predict(row)[0])
            confidence = 0.85
        return LABEL_TO_ATTACK.get(raw_label, raw_label.upper()), confidence
