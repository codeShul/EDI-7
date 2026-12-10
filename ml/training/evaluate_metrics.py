"""Print or recompute evaluation benchmarks for trained SecureMesh AI IDS models."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import classification_report

from .generate_dataset import DEFAULT_OUTPUT
from .train_models import MODELS_DIR


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate saved SecureMesh AI IDS models.")
    parser.add_argument("--models-dir", type=Path, default=MODELS_DIR)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    metrics_file = args.models_dir / "metrics.json"
    if metrics_file.exists():
        report = json.loads(metrics_file.read_text(encoding="utf-8"))
        print("=== Benchmark Summary ===")
        print(f"Selected backend model: {report['selected_backend_model']}")
        for name, m in report["models"].items():
            print(
                f"  {name:15s} | acc={m['test_accuracy']:.4f} | prec={m['test_precision_macro']:.4f} "
                f"| rec={m['test_recall_macro']:.4f} | f1={m['test_f1_macro']:.4f} | {m['inference_latency_ms']:.4f}ms"
            )

    bundle_path = args.models_dir / "ids_model.joblib"
    if bundle_path.exists() and args.dataset.exists():
        bundle = joblib.load(bundle_path)
        df = pd.read_csv(args.dataset)
        preds = bundle["model"].predict(df[bundle["feature_names"]])
        print("\n=== Full-Dataset Classification Report (ids_model) ===")
        print(classification_report(df["label"], preds, digits=4))


if __name__ == "__main__":
    main()
