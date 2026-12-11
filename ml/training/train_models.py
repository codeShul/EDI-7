"""Train and benchmark Decision Tree, Random Forest, and SVM classifiers for SecureMesh AI.

Saves:
  - ml/models/ids_model.joblib      (best backend classifier + metadata)
  - ml/models/tinyml_tree.joblib    (pruned DecisionTree for C++ ESP32 export)
  - ml/models/random_forest.joblib  (Random Forest for optional C++ export)
  - ml/models/metrics.json          (5-fold CV, test metrics, latency)
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from .generate_dataset import CLASSES, DEFAULT_OUTPUT, FEATURE_NAMES, generate_dataset

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"


def build_candidates(seed: int = 42) -> dict[str, object]:
    """Return candidate classifiers for edge PC and TinyML comparison."""
    return {
        "decision_tree": DecisionTreeClassifier(max_depth=6, min_samples_leaf=4, random_state=seed),
        "random_forest": RandomForestClassifier(
            n_estimators=25, max_depth=8, min_samples_leaf=2, random_state=seed
        ),
        "svm_rbf": Pipeline([
            ("scaler", StandardScaler()),
            ("svc", SVC(kernel="rbf", C=2.0, probability=True, random_state=seed)),
        ]),
    }


def _benchmark_latency_ms(model, X_sample, repeats: int = 200) -> float:
    """Average single-row inference latency in milliseconds."""
    row = X_sample.iloc[[0]] if hasattr(X_sample, "iloc") else X_sample[:1]
    start = time.perf_counter()
    for _ in range(repeats):
        model.predict(row)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return round(elapsed_ms / repeats, 4)


def train_and_evaluate(dataset_path: Path = DEFAULT_OUTPUT, models_dir: Path = MODELS_DIR, seed: int = 42) -> dict:
    if not dataset_path.exists():
        generate_dataset(dataset_path, seed=seed)

    df = pd.read_csv(dataset_path)
    X = df[FEATURE_NAMES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=seed
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    results = {}
    fitted = {}

    for name, clf in build_candidates(seed).items():
        cv_scores = cross_val_score(clf, X_train, y_train, cv=cv, scoring="f1_macro")
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)

        results[name] = {
            "cv_f1_mean": round(float(cv_scores.mean()), 4),
            "cv_f1_std": round(float(cv_scores.std()), 4),
            "test_accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "test_precision_macro": round(float(precision_score(y_test, preds, average="macro")), 4),
            "test_recall_macro": round(float(recall_score(y_test, preds, average="macro")), 4),
            "test_f1_macro": round(float(f1_score(y_test, preds, average="macro")), 4),
            "inference_latency_ms": _benchmark_latency_ms(clf, X_test),
            "confusion_matrix": confusion_matrix(y_test, preds, labels=CLASSES).tolist(),
        }
        fitted[name] = clf

    # Select using training-only cross-validation; the held-out test set must
    # not influence model selection.
    best_name = max(
        results.keys(),
        key=lambda k: (results[k]["cv_f1_mean"], 1 if k == "random_forest" else 0),
    )

    models_dir.mkdir(parents=True, exist_ok=True)
    backend_bundle = {
        "model": fitted[best_name],
        "model_name": best_name,
        "feature_names": FEATURE_NAMES,
        "classes": list(fitted[best_name].classes_),
    }
    joblib.dump(backend_bundle, models_dir / "ids_model.joblib")

    dt_bundle = {
        "model": fitted["decision_tree"],
        "model_name": "decision_tree",
        "feature_names": FEATURE_NAMES,
        "classes": list(fitted["decision_tree"].classes_),
    }
    joblib.dump(dt_bundle, models_dir / "tinyml_tree.joblib")

    forest_bundle = {
        "model": fitted["random_forest"],
        "model_name": "random_forest",
        "feature_names": FEATURE_NAMES,
        "classes": list(fitted["random_forest"].classes_),
    }
    joblib.dump(forest_bundle, models_dir / "random_forest.joblib")

    report = {
        "dataset": str(dataset_path),
        "samples": len(df),
        "features": FEATURE_NAMES,
        "classes": CLASSES,
        "selected_backend_model": best_name,
        "models": results,
    }
    (models_dir / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SecureMesh AI IDS classifiers.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--models-dir", type=Path, default=MODELS_DIR)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    report = train_and_evaluate(args.dataset, args.models_dir, args.seed)
    print(f"Trained on {report['samples']} samples; best backend model: {report['selected_backend_model']}")
    for name, m in report["models"].items():
        print(
            f"  {name:15s} acc={m['test_accuracy']:.4f} f1={m['test_f1_macro']:.4f} "
            f"cv={m['cv_f1_mean']:.4f}+/-{m['cv_f1_std']:.4f} lat={m['inference_latency_ms']:.4f}ms"
        )


if __name__ == "__main__":
    main()
