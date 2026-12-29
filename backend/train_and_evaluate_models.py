"""
ThreatCopilot Machine Learning Model Training and Evaluation Pipeline.

Models:
1. Logistic Regression (Linear Baseline)
2. Random Forest (Ensemble Tree Baseline)
3. XGBoost (Gradient Boosted Decision Trees)

Evaluates:
- Training on 1:1 balanced ratio (598 positives : 535 controls)
- Testing on imbalanced test sets (104 positives : 330 controls, or scaled 1:10)
- Computes: Precision, Recall, F1-Score, ROC-AUC, PR-AUC, Confusion Matrix
- Feature Importance ranking across the 9 historical behavioral features.
"""

import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    classification_report,
)
import xgboost as xgb
import joblib

DATA_DIR = Path("datasets/lanl")
MODEL_DIR = Path("models")
MODEL_DIR.mkdir(parents=True, exist_ok=True)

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


def load_dataset(train_control_csv: Path, test_control_csv: Path):
    train_pos = pd.read_csv(DATA_DIR / "positive_train.csv")
    test_pos = pd.read_csv(DATA_DIR / "positive_test.csv")

    train_ctrl = pd.read_csv(train_control_csv)
    test_ctrl = pd.read_csv(test_control_csv)

    train_pos["target"] = 1
    test_pos["target"] = 1
    train_ctrl["target"] = 0
    test_ctrl["target"] = 0

    df_train = pd.concat([train_pos, train_ctrl], ignore_index=True)
    df_test = pd.concat([test_pos, test_ctrl], ignore_index=True)

    X_train = df_train[FEATURE_COLS].astype(float)
    y_train = df_train["target"].astype(int)

    X_test = df_test[FEATURE_COLS].astype(float)
    y_test = df_test["target"].astype(int)

    print(f"Loaded Training Set: {len(X_train)} rows (Pos: {sum(y_train==1)}, Ctrl: {sum(y_train==0)})")
    print(f"Loaded Testing Set:  {len(X_test)} rows (Pos: {sum(y_test==1)}, Ctrl: {sum(y_test==0)})")

    for name, X in (("train", X_train), ("test", X_test)):
        values = X.to_numpy()
        if not np.isfinite(values).all() or (values < 0).any():
            raise ValueError(f"Invalid feature values in {name}")

    if df_train.line_number.duplicated().any():
        raise ValueError("Duplicate training records")

    if df_test.line_number.duplicated().any():
        raise ValueError("Duplicate testing records")

    if set(df_train.line_number) & set(df_test.line_number):
        raise ValueError("Train/test record overlap")

    if df_train.timestamp.max() >= df_test.timestamp.min():
        raise ValueError("Chronological separation violated")

    return X_train, y_train, X_test, y_test, df_test


def evaluate_model(name, model, X_test, y_test):
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else y_pred

    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    roc_auc = roc_auc_score(y_test, y_prob)
    pr_auc = average_precision_score(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred).tolist()

    metrics = {
        "model": name,
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "roc_auc": round(float(roc_auc), 4),
        "average_precision": round(float(pr_auc), 4),
        "provisional_control_false_positive_rate": round(
            cm[0][1] / max(1, cm[0][0] + cm[0][1]), 4
        ),
        "confusion_matrix": {
            "true_negatives": cm[0][0],
            "false_positives": cm[0][1],
            "false_negatives": cm[1][0],
            "true_positives": cm[1][1],
        },
    }
    return metrics


def main():
    global MODEL_DIR
    parser = argparse.ArgumentParser(description="ThreatCopilot Model Training")
    parser.add_argument(
        "--train-controls",
        default=str(DATA_DIR / "comparison_controls_train_primary_tier1.csv"),
        help="Path to training control CSV",
    )
    parser.add_argument(
        "--test-controls",
        default=str(DATA_DIR / "comparison_controls_test_1to10_primary_tier1.csv"),
        help="Path to testing control CSV",
    )
    parser.add_argument(
        "--output-dir",
        default="models/lanl_primary_tier1",
    )
    args = parser.parse_args()

    MODEL_DIR = Path(args.output_dir)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    train_path = Path(args.train_controls)
    test_path = Path(args.test_controls)

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(f"Missing input control files: {train_path} or {test_path}")

    X_train, y_train, X_test, y_test, df_test = load_dataset(train_path, test_path)

    results = []

    # 1. Logistic Regression
    print("\n--- Training Logistic Regression ---")
    lr = make_pipeline(
        StandardScaler(),
        LogisticRegression(
            max_iter=2000,
            random_state=42,
            class_weight="balanced",
        ),
    )
    lr.fit(X_train, y_train)
    m_lr = evaluate_model("Logistic_Regression", lr, X_test, y_test)
    results.append(m_lr)
    joblib.dump(lr, MODEL_DIR / "logistic_regression.joblib")

    # 2. Random Forest
    print("\n--- Training Random Forest ---")
    rf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, class_weight="balanced")
    rf.fit(X_train, y_train)
    m_rf = evaluate_model("Random_Forest", rf, X_test, y_test)
    results.append(m_rf)
    joblib.dump(rf, MODEL_DIR / "random_forest.joblib")

    # 3. XGBoost
    print("\n--- Training XGBoost ---")
    scale_pos = (y_train == 0).sum() / (y_train == 1).sum()
    xgb_clf = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.05,
        scale_pos_weight=scale_pos,
        random_state=42,
        eval_metric="logloss",
    )
    xgb_clf.fit(X_train, y_train)
    m_xgb = evaluate_model("XGBoost", xgb_clf, X_test, y_test)
    results.append(m_xgb)
    joblib.dump(xgb_clf, MODEL_DIR / "xgboost.joblib")

    # Feature Importance (Random Forest)
    fi = dict(zip(FEATURE_COLS, [round(float(v), 4) for v in rf.feature_importances_]))
    fi_sorted = dict(sorted(fi.items(), key=lambda item: item[1], reverse=True))

    host_results = {}

    for host, group in df_test.groupby("source_computer"):
        indices = group.index
        yh = y_test.loc[indices]
        Xh = X_test.loc[indices]

        if yh.nunique() < 2:
            continue

        host_results[host] = {
            "samples": len(group),
            "positives": int(yh.sum()),
            "controls": int((yh == 0).sum()),
            "models": [
                evaluate_model(name, model, Xh, yh)
                for name, model in [
                    ("Logistic_Regression", lr),
                    ("Random_Forest", rf),
                    ("XGBoost", xgb_clf),
                ]
            ],
        }

    summary = {
        "seed": 42,
        "feature_columns": FEATURE_COLS,
        "train_control_file": str(train_path),
        "test_control_file": str(test_path),
        "train_positives": int(y_train.sum()),
        "train_controls": int((y_train == 0).sum()),
        "test_positives": int(y_test.sum()),
        "test_controls": int((y_test == 0).sum()),
        "test_prevalence": float(y_test.mean()),
        "control_label_status": "provisional_unlabelled",
        "decision_threshold": 0.5,
        "host_specific_results": host_results,
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "models_evaluated": results,
        "feature_importances_random_forest": fi_sorted,
    }

    eval_output = MODEL_DIR / "evaluation_results.json"
    with eval_output.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n========== MODEL EVALUATION SUMMARY ==========")
    print(json.dumps(summary, indent=2))
    print(f"\nResults saved to: {eval_output}")


if __name__ == "__main__":
    main()
