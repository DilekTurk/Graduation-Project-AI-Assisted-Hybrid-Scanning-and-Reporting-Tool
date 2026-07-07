from pathlib import Path

import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder


DATASET_PATH = Path("dataset/vulnerability_ml_dataset.csv")
MODEL_DIR = Path("models")
MODEL_PATH = MODEL_DIR / "risk_model.pkl"


def main() -> None:
    print("=== Training ML Risk Model ===")

    if not DATASET_PATH.exists():
        print(f"Dataset not found: {DATASET_PATH}")
        return

    df = pd.read_csv(DATASET_PATH)

    print(f"Dataset loaded successfully.")
    print(f"Total rows: {len(df)}")
    print("\nColumns:")
    print(df.columns.tolist())

    required_columns = [
        "scan_type",
        "port",
        "service",
        "finding_type",
        "cvss_score",
        "exploit_available",
        "risk_label"
    ]

    missing_columns = [col for col in required_columns if col not in df.columns]

    if missing_columns:
        print("\nMissing columns:")
        print(missing_columns)
        return

    df = df.sample(frac=1, random_state=42).reset_index(drop=True)

    X = df.drop("risk_label", axis=1)
    y = df["risk_label"]

    categorical_features = [
        "scan_type",
        "service",
        "finding_type"
    ]

    numeric_features = [
        "port",
        "cvss_score",
        "exploit_available"
    ]

    preprocessor = ColumnTransformer(
        transformers=[
            ("categorical", OneHotEncoder(handle_unknown="ignore"), categorical_features),
            ("numeric", "passthrough", numeric_features)
        ]
    )

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        class_weight="balanced"
    )

    pipeline = Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            ("model", model)
        ]
    )

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    print("\nTraining rows:", len(X_train))
    print("Test rows:", len(X_test))

    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)

    print("\n=== Model Evaluation ===")
    print(f"Accuracy: {accuracy:.2f}")

    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    #MODEL_DIR.mkdir(exist_ok=True)
    #joblib.dump(pipeline, MODEL_PATH)

    print(f"\nModel saved to: {MODEL_PATH}")


if __name__ == "__main__":
    main()