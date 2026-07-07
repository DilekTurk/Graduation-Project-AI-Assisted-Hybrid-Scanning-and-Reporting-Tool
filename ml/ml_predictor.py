import sys 
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

def resource_path(relative_path: str) -> Path:    
    if hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / relative_path
    return Path(relative_path)

MODEL_PATH = resource_path("models/risk_model.pkl")


MODEL_COLUMNS = [
    "scan_type",
    "port",
    "service",
    "finding_type",
    "cvss_score",
    "exploit_available"
]


def predict_ml_risks(enriched_features: list[dict[str, Any]]) -> list[str]:     
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"ML model not found: {MODEL_PATH}")

    model = joblib.load(MODEL_PATH)

    df = pd.DataFrame(enriched_features)

    X = df[MODEL_COLUMNS]

    predictions = model.predict(X)

    return predictions.tolist()