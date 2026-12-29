"""
ThreatCopilot Alert Prioritization & Information Retrieval Ranking Engine.

Evaluates RQ2:
- Ranks incoming security alerts by predicted maliciousness / risk score.
- Computes Information Retrieval metrics:
  * Precision@K (K = 5, 10, 20, 50)
  * Recall@K
  * NDCG@K (Normalized Discounted Cumulative Gain)
  * Average Precision for the evaluation queue
- Compares ML-Assisted Ranking against:
  1. Random (Unranked Queue Baseline)
  2. Static FIFO (Timestamp-only Baseline)
"""

import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
import joblib

DATA_DIR = Path("datasets/lanl")
MODEL_DIR = Path("models")

FEATURE_COLS = [
    "user_auth_count_5m",
    "user_auth_count_1h",
    "user_failure_count_1h",
    "user_unique_destinations_1h",
    "source_auth_count_5m",
    "source_auth_count_1h",
    "source_failure_count_1h",
    "destination_auth_count_1h",
    "destination_unique_source_users_1h",
]


def dcg_at_k(r, k):
    r = np.asarray(r, dtype=float)[:k]
    if r.size:
        return np.sum(r / np.log2(np.arange(2, r.size + 2)))
    return 0.0


def ndcg_at_k(r, k):
    dcg_max = dcg_at_k(sorted(r, reverse=True), k)
    if not dcg_max:
        return 0.0
    return dcg_at_k(r, k) / dcg_max


def evaluate_ranking(labels, scores, k_list=[5, 10, 20, 50]):
    # Sort descending by priority score
    order = np.argsort(-np.asarray(scores), kind='stable')
    sorted_labels = np.array(labels)[order]

    total_positives = sum(labels)
    metrics = {}

    for k in k_list:
        top_k = sorted_labels[:k]
        hits = sum(top_k)
        prec_k = hits / len(top_k) if len(top_k) else 0
        rec_k = hits / total_positives if total_positives > 0 else 0
        ndcg_k = ndcg_at_k(sorted_labels, k)

        metrics[f"P@{k}"] = round(float(prec_k), 4)
        metrics[f"R@{k}"] = round(float(rec_k), 4)
        metrics[f"NDCG@{k}"] = round(float(ndcg_k), 4)

    cumulative_hits = np.cumsum(sorted_labels)
    precision_at_rank = cumulative_hits / np.arange(
        1, len(sorted_labels) + 1
    )

    queue_ap = (
        np.sum(precision_at_rank * sorted_labels) /
        total_positives if total_positives else 0.0
    )

    metrics["queue_average_precision"] = round(float(queue_ap), 4)

    return metrics


def main():
    parser = argparse.ArgumentParser(description="ThreatCopilot Prioritization Evaluation")
    parser.add_argument("--test-controls", default=str(DATA_DIR / "comparison_controls_test_1to10_primary_tier1.csv"))
    parser.add_argument("--model", default=str(MODEL_DIR / "xgboost.joblib"))
    args = parser.parse_args()

    test_pos = pd.read_csv(DATA_DIR / "positive_test.csv")
    test_ctrl = pd.read_csv(args.test_controls)

    test_pos["target"] = 1
    test_ctrl["target"] = 0

    df_test = pd.concat(
        [test_pos, test_ctrl], ignore_index=True
    ).sort_values(
        ["timestamp", "line_number"]
    ).reset_index(drop=True)
    X = df_test[FEATURE_COLS].astype(float)

    if not np.isfinite(X.to_numpy()).all() or (X.to_numpy() < 0).any():
        raise ValueError("Invalid test feature values")
    y = df_test["target"].values

    model = joblib.load(args.model)
    ml_scores = model.predict_proba(X)[:, 1]

    # Baseline 1: Unranked Random
    np.random.seed(42)
    random_scores = np.random.rand(len(y))

    # Baseline 2: Static FIFO (timestamps reversed or sequential)
    fifo_scores = -df_test["timestamp"].to_numpy(dtype=float)

    heuristic_scores = df_test[
        "source_auth_count_1h"
    ].to_numpy(dtype=float)

    ml_metrics = evaluate_ranking(y, ml_scores)
    random_metrics = evaluate_ranking(y, random_scores)
    fifo_metrics = evaluate_ranking(y, fifo_scores)

    summary = {
        "evaluation_pool": len(y),
        "confirmed_positive_events": int(sum(y)),
        "provisional_control_events": int(sum(y == 0)),
        "model_path": args.model,
        "test_control_file": args.test_controls,
        "authentication_volume_baseline": evaluate_ranking(
            y, heuristic_scores
        ),
        "ml_assisted_ranking": ml_metrics,
        "fifo_baseline": fifo_metrics,
        "random_baseline": random_metrics,
    }

    out_file = Path(args.model).parent / (
        Path(args.model).stem + "_ranking_results.json"
    )
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n========== ALERT PRIORITIZATION EVALUATION (RQ2) ==========")
    print(json.dumps(summary, indent=2))
    print(f"Results saved to: {out_file}")


if __name__ == "__main__":
    main()
