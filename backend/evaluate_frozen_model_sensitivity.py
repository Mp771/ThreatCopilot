import json
from pathlib import Path

import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    balanced_accuracy_score,
)

DATA_DIR = Path("datasets/lanl")
MODEL_DIR = Path("models/lanl_primary_tier1")
OUTPUT_DIR = Path("models/lanl_primary_plus_strict_sensitivity")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

with (MODEL_DIR / "evaluation_results.json").open(
    encoding="utf-8"
) as f:
    primary_results = json.load(f)

FEATURE_COLUMNS = primary_results["feature_columns"]
THRESHOLD = primary_results["decision_threshold"]

MODEL_NAMES = [
    "logistic_regression",
    "random_forest",
    "xgboost",
]

positive = pd.read_csv(DATA_DIR / "positive_test.csv")

primary_controls = pd.read_csv(
    DATA_DIR / "comparison_controls_test_1to10_primary_tier1.csv"
)

strict_controls = pd.read_csv(
    DATA_DIR / "comparison_controls_test_primary_plus_strict_tier1.csv"
)

assert len(positive) == 104
assert len(primary_controls) == 330
assert len(strict_controls) == 138

assert positive["ground_truth_label"].eq("redteam_exact").all()

for controls in [primary_controls, strict_controls]:
    assert controls["ground_truth_label"].eq(
        "unlabelled_control"
    ).all()

assert strict_controls["line_number"].is_unique
assert primary_controls["line_number"].is_unique
assert positive["line_number"].is_unique

assert set(strict_controls["line_number"]).issubset(
    set(primary_controls["line_number"])
)

assert not set(positive["line_number"]).intersection(
    primary_controls["line_number"]
)

pd.testing.assert_frame_equal(
    strict_controls.set_index("line_number")[
        FEATURE_COLUMNS
    ].sort_index(),
    primary_controls.set_index("line_number").loc[
        strict_controls["line_number"], FEATURE_COLUMNS
    ].sort_index(),
    check_dtype=False,
)

def build_dataset(controls):
    dataset = pd.concat(
        [
            positive.assign(target=1),
            controls.assign(target=0),
        ],
        ignore_index=True,
    )

    assert not dataset[FEATURE_COLUMNS].isna().any().any()

    return dataset

def evaluate(y, scores):
    predictions = (scores >= THRESHOLD).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y,
        predictions,
        labels=[0, 1],
    ).ravel()

    both_classes = len(set(y)) == 2

    return {
        "samples": int(len(y)),
        "positives": int(sum(y)),
        "controls": int(len(y) - sum(y)),
        "positive_prevalence": round(float(y.mean()), 4),
        "accuracy": round(
            accuracy_score(y, predictions), 4
        ),
        "balanced_accuracy": round(
            balanced_accuracy_score(y, predictions), 4
        ) if both_classes else None,
        "precision": round(
            precision_score(y, predictions, zero_division=0), 4
        ),
        "recall": round(
            recall_score(y, predictions, zero_division=0), 4
        ),
        "f1_score": round(
            f1_score(y, predictions, zero_division=0), 4
        ),
        "roc_auc": round(
            roc_auc_score(y, scores), 4
        ) if both_classes else None,
        "average_precision": round(
            average_precision_score(y, scores), 4
        ) if both_classes else None,
        "provisional_control_false_positive_rate": round(
            float(fp / (fp + tn)), 4
        ) if fp + tn else None,
        "confusion_matrix": {
            "true_negatives": int(tn),
            "false_positives": int(fp),
            "false_negatives": int(fn),
            "true_positives": int(tp),
        },
        "limited_control_support": bool(tn + fp < 20),
    }

datasets = {
    "primary_tier1": build_dataset(primary_controls),
    "primary_plus_strict_tier1": build_dataset(strict_controls),
}

results = {
    "experiment": "frozen_model_control_sensitivity",
    "models_retrained": False,
    "decision_threshold": THRESHOLD,
    "feature_columns": FEATURE_COLUMNS,
    "control_label_status": "provisional_unlabelled",
    "evaluations": {},
}

for cohort_name, dataset in datasets.items():

    print(f"\n========== {cohort_name} ==========")

    cohort_results = {}

    for model_name in MODEL_NAMES:

        model = joblib.load(
            MODEL_DIR / f"{model_name}.joblib"
        )

        X = dataset[FEATURE_COLUMNS]
        y = dataset["target"]

        scores = model.predict_proba(X)[:, 1]

        overall = evaluate(y, scores)

        scored = dataset.assign(score=scores)

        host_results = {}

        for host, group in scored.groupby("source_computer"):
            host_results[str(host)] = evaluate(
                group["target"],
                group["score"].to_numpy(),
            )

        cohort_results[model_name] = {
            "overall": overall,
            "host_specific": host_results,
        }

        print(
            f"{model_name}: "
            f"AUC={overall['roc_auc']} | "
            f"AP={overall['average_precision']} | "
            f"F1={overall['f1_score']} | "
            f"Recall={overall['recall']} | "
            f"Control FPR="
            f"{overall['provisional_control_false_positive_rate']}"
        )

    results["evaluations"][cohort_name] = cohort_results

    # Diagnostic baseline: host-label association.
    # This is not a deployable model.
    host_scores = dataset["source_computer"].eq(
        "C17693"
    ).astype(float).to_numpy()

    cohort_results["host_only_diagnostic"] = evaluate(
        dataset["target"],
        host_scores,
    )

results["metric_changes"] = {}

for model_name in MODEL_NAMES:

    before = results["evaluations"][
        "primary_tier1"
    ][model_name]["overall"]

    after = results["evaluations"][
        "primary_plus_strict_tier1"
    ][model_name]["overall"]

    metrics = [
        "accuracy",
        "balanced_accuracy",
        "precision",
        "recall",
        "f1_score",
        "roc_auc",
        "average_precision",
        "provisional_control_false_positive_rate",
    ]

    results["metric_changes"][model_name] = {
        metric: round(after[metric] - before[metric], 4)
        for metric in metrics
    }

    assert (
        before["confusion_matrix"]["true_positives"]
        == after["confusion_matrix"]["true_positives"]
    ), "Frozen-model positive predictions changed"

    assert (
        before["confusion_matrix"]["false_negatives"]
        == after["confusion_matrix"]["false_negatives"]
    ), "Frozen-model positive predictions changed"

output_path = OUTPUT_DIR / "frozen_model_sensitivity_results.json"

with output_path.open("w", encoding="utf-8") as f:
    json.dump(results, f, indent=2, allow_nan=False)

print("\n========== METRIC CHANGES ==========")
print(json.dumps(results["metric_changes"], indent=2))

print(f"\nResults saved to: {output_path}")
