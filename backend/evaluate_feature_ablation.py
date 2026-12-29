import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.base import clone
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
)

DATA_DIR = Path("datasets/lanl")
MODEL_DIR = Path("models/lanl_primary_tier1")
OUTPUT_DIR = Path("models/lanl_feature_ablation")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

with (MODEL_DIR / "evaluation_results.json").open(
    encoding="utf-8"
) as f:
    original_results = json.load(f)

FEATURE_COLUMNS = original_results["feature_columns"]

FEATURE_GROUPS = {
    "A1_all_features": FEATURE_COLUMNS,
    "A2_user_only": [
        f for f in FEATURE_COLUMNS
        if f.startswith("user_")
    ],
    "A3_source_only": [
        f for f in FEATURE_COLUMNS
        if f.startswith("source_")
    ],
    "A4_destination_only": [
        f for f in FEATURE_COLUMNS
        if f.startswith("destination_")
    ],
    "A5_without_destination": [
        f for f in FEATURE_COLUMNS
        if not f.startswith("destination_")
    ],
}

MODEL_NAMES = [
    "logistic_regression",
    "random_forest",
    "xgboost",
]

EXPECTED_FEATURE_COUNTS = [9, 4, 3, 2, 7]

assert [
    len(v) for v in FEATURE_GROUPS.values()
] == EXPECTED_FEATURE_COUNTS

def read_partition(positive_file, control_file):

    positives = pd.read_csv(DATA_DIR / positive_file)
    controls = pd.read_csv(DATA_DIR / control_file)

    assert positives["ground_truth_label"].eq(
        "redteam_exact"
    ).all()

    assert controls["ground_truth_label"].eq(
        "unlabelled_control"
    ).all()

    df = pd.concat(
        [
            positives.assign(target=1),
            controls.assign(target=0),
        ],
        ignore_index=True,
    )

    assert df["line_number"].is_unique

    values = df[FEATURE_COLUMNS].to_numpy(dtype=float)

    assert np.isfinite(values).all()
    assert (values >= 0).all()

    return df

train = read_partition(
    "positive_train.csv",
    "comparison_controls_train_primary_tier1.csv",
)

test = read_partition(
    "positive_test.csv",
    "comparison_controls_test_1to10_primary_tier1.csv",
)

assert len(train) == 1133
assert len(test) == 434

assert not set(train["line_number"]).intersection(
    test["line_number"]
)

assert train["timestamp"].max() < test["timestamp"].min()

y_train = train["target"]
y_test = test["target"]

def evaluate(scores):

    scores = np.asarray(scores, dtype=float)
    predictions = (scores >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1],
    ).ravel()

    scored = test.assign(score=scores)

    host_metrics = {}

    weighted_auc_sum = 0.0
    total_pairs = 0

    for host, group in scored.groupby("source_computer"):

        yh = group["target"]
        sh = group["score"]

        positives = int(yh.sum())
        controls = int(len(yh) - positives)

        if positives == 0 or controls == 0:
            continue

        auc = float(roc_auc_score(yh, sh))
        pairs = positives * controls

        weighted_auc_sum += auc * pairs
        total_pairs += pairs

        host_metrics[str(host)] = {
            "positives": positives,
            "controls": controls,
            "roc_auc": round(auc, 4),
            "average_precision": round(
                float(average_precision_score(yh, sh)), 4
            ),
        }

    return {
        "precision": round(
            float(precision_score(
                y_test, predictions, zero_division=0
            )), 4
        ),
        "recall": round(
            float(recall_score(
                y_test, predictions, zero_division=0
            )), 4
        ),
        "f1_score": round(
            float(f1_score(
                y_test, predictions, zero_division=0
            )), 4
        ),
        "pooled_roc_auc": round(
            float(roc_auc_score(y_test, scores)), 4
        ),
        "average_precision": round(
            float(average_precision_score(y_test, scores)), 4
        ),
        "within_host_pair_weighted_auc": round(
            weighted_auc_sum / total_pairs, 4
        ) if total_pairs else None,
        "provisional_control_false_positive_rate": round(
            float(fp / (fp + tn)), 4
        ),
        "host_specific": host_metrics,
    }

results = []

# Host-only diagnostic baseline.
# Host-label frequencies are derived from training only.

host_rates = train.groupby(
    "source_computer"
)["target"].mean()

host_scores = test["source_computer"].map(
    host_rates
).fillna(
    float(y_train.mean())
).to_numpy()

host_baseline = {
    "experiment": "A0_host_only",
    "model": "training_host_label_frequency",
    "feature_count": 1,
    "metrics": evaluate(host_scores),
}

results.append(host_baseline)

print("\n========== HOST-ONLY DIAGNOSTIC ==========")
print(json.dumps(host_baseline, indent=2))

# Clone the original estimators so that each ablation
# is trained from scratch using identical hyperparameters.

for experiment, features in FEATURE_GROUPS.items():

    print(f"\n========== {experiment} ==========")

    for model_name in MODEL_NAMES:

        original_model = joblib.load(
            MODEL_DIR / f"{model_name}.joblib"
        )

        model = clone(original_model)

        X_train = train[features].astype(float)
        X_test = test[features].astype(float)

        model.fit(X_train, y_train)

        probabilities = model.predict_proba(
            X_test
        )[:, 1]

        metrics = evaluate(probabilities)

        result = {
            "experiment": experiment,
            "model": model_name,
            "feature_count": len(features),
            "features": features,
            "metrics": metrics,
        }

        results.append(result)

        print(
            f"{model_name:22s} | "
            f"Pooled AUC: {metrics['pooled_roc_auc']:.4f} | "
            f"Within-host AUC: "
            f"{metrics['within_host_pair_weighted_auc']:.4f} | "
            f"AP: {metrics['average_precision']:.4f} | "
            f"F1: {metrics['f1_score']:.4f}"
        )

summary = {
    "experiment_type": "exploratory_feature_ablation",
    "training_samples": len(train),
    "testing_samples": len(test),
    "test_positive_prevalence": float(y_test.mean()),
    "control_label_status": "provisional_unlabelled",
    "training_policy": "primary_tier1",
    "testing_policy": "primary_tier1",
    "decision_threshold": 0.5,
    "results": results,
}

json_path = OUTPUT_DIR / "feature_ablation_results.json"

with json_path.open("w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2, allow_nan=False)

table_rows = []

for result in results:

    metrics = result["metrics"]

    row = {
        "experiment": result["experiment"],
        "model": result["model"],
        "feature_count": result["feature_count"],
    }

    row.update({
        k: v for k, v in metrics.items()
        if k != "host_specific"
    })

    for host, values in metrics["host_specific"].items():
        row[f"{host}_auc"] = values["roc_auc"]

    table_rows.append(row)

table = pd.DataFrame(table_rows)

table.to_csv(
    OUTPUT_DIR / "feature_ablation_comparison.csv",
    index=False,
)

print("\n========== FINAL COMPARISON ==========")

print(table[
    [
        "experiment",
        "model",
        "pooled_roc_auc",
        "within_host_pair_weighted_auc",
        "average_precision",
        "f1_score",
        "C17693_auc",
        "C19932_auc",
    ]
].to_string(index=False))

print(f"\nResults saved to: {json_path}")

