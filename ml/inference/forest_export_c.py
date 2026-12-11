"""Export a scikit-learn RandomForestClassifier as a standalone C++ model."""
from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from .model_export_c import CLASS_TO_ENUM
from ..training.generate_dataset import FEATURE_NAMES


def export_forest(model_path: Path, output_header: Path) -> Path:
    bundle = joblib.load(model_path)
    model = bundle["model"]
    if not isinstance(model, RandomForestClassifier) or model.n_outputs_ != 1:
        raise ValueError("Expected a fitted, single-output RandomForestClassifier")
    if list(bundle["feature_names"]) != FEATURE_NAMES:
        raise ValueError("Model features do not match firmware feature order")
    classes = [str(label) for label in model.classes_]
    if len(set(classes)) != len(classes) or any(label not in CLASS_TO_ENUM for label in classes):
        raise ValueError("Unsupported model classes")

    trees = []
    leaves = []
    roots = []
    for estimator in model.estimators_:
        tree = estimator.tree_
        roots.append(len(trees))
        offset = len(trees)
        for node in range(tree.node_count):
            feature = int(tree.feature[node])
            if feature < 0:
                values = np.asarray(tree.value[node][0], dtype=float)
                values /= values.sum()
                leaf_index = len(leaves)
                leaves.append(values)
                trees.append((-1, leaf_index, 0, 0.0))
            else:
                trees.append((feature, offset + int(tree.children_left[node]),
                              offset + int(tree.children_right[node]), float(tree.threshold[node])))

    if len(trees) > 65535 or len(leaves) > 65535:
        raise ValueError("Forest is too large for 16-bit node indices")
    nodes_text = ",\n".join(
        f"    {{{feature}, {left}, {right}, {threshold:.17g}}}"
        for feature, left, right, threshold in trees
    )
    leaves_text = ",\n".join(
        "    {" + ", ".join(f"{value:.9g}f" if value not in (0, 1) else f"{int(value)}.0f" for value in row) + "}"
        for row in leaves
    )
    class_text = ", ".join(str(CLASS_TO_ENUM[label][1]) for label in classes)
    header = f"""#ifndef SECUREMESH_FOREST_MODEL_H
#define SECUREMESH_FOREST_MODEL_H
#include <stdint.h>

// Generated from {len(roots)} fitted trees. Feature order matches FEATURE_NAMES.
struct ForestNode {{ int16_t feature; uint16_t left; uint16_t right; double threshold; }};
static const ForestNode forest_nodes[] = {{
{nodes_text}
}};
static const float forest_leaves[][ {len(classes)} ] = {{
{leaves_text}
}};
static const uint16_t forest_roots[] = {{{", ".join(map(str, roots))}}};
static const uint8_t forest_classes[] = {{{class_text}}};

inline int forest_predict(const float features[{len(FEATURE_NAMES)}], float* confidence) {{
    float scores[{len(classes)}] = {{}};
    for (uint16_t root : forest_roots) {{
        uint16_t node = root;
        while (forest_nodes[node].feature >= 0) {{
            const ForestNode& current = forest_nodes[node];
            node = features[current.feature] <= current.threshold ? current.left : current.right;
        }}
        uint16_t leaf = forest_nodes[node].left;
        for (unsigned int c = 0; c < {len(classes)}; ++c) scores[c] += forest_leaves[leaf][c];
    }}
    unsigned int best = 0;
    for (unsigned int c = 1; c < {len(classes)}; ++c) {{
        if (scores[c] > scores[best]) best = c;
    }}
    if (confidence) *confidence = scores[best] / {len(roots)}.0f;
    return forest_classes[best];
}}
#endif
"""
    output_header.parent.mkdir(parents=True, exist_ok=True)
    output_header.write_text(header, encoding="utf-8")
    return output_header


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(f"Exported forest to {export_forest(args.model, args.output)}")


if __name__ == "__main__":
    main()
