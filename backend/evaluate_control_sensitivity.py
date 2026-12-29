import csv
import json
from pathlib import Path
from collections import defaultdict, Counter

from app.services.ingestion.lanl_comparison import (
    prior_positive_contamination_reasons,
)

DATA_DIR = Path("datasets/lanl")

def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

labels = read_csv(DATA_DIR / "labeled_events.csv")

history = {
    "source_users": defaultdict(list),
    "source_computers": defaultdict(list),
    "destination_computers": defaultdict(list),
}

for row in labels:
    timestamp = int(row["timestamp"])

    history["source_users"][
        row["source_user"]
    ].append(timestamp)

    history["source_computers"][
        row["source_computer"]
    ].append(timestamp)

    history["destination_computers"][
        row["destination_computer"]
    ].append(timestamp)

for entity_map in history.values():
    for timestamps in entity_map.values():
        timestamps.sort()

partitions = {
    "train": (
        "comparison_controls_train_primary_tier1.csv",
        "comparison_controls_train_primary_plus_strict_tier1.csv",
    ),
    "test": (
        "comparison_controls_test_1to10_primary_tier1.csv",
        "comparison_controls_test_primary_plus_strict_tier1.csv",
    ),
}

summary = {
    "experiment": "primary_plus_strict_sensitivity",
    "window_seconds": 3600,
    "known_label_count": len(labels),
    "partitions": {},
}

for partition, (source_name, output_name) in partitions.items():

    rows = read_csv(DATA_DIR / source_name)

    retained = []
    rejected = []
    reasons_count = Counter()

    for row in rows:

        candidate = {
            "timestamp": int(row["timestamp"]),
            "source_user": row["source_user"],
            "source_computer": row["source_computer"],
            "destination_computer": row["destination_computer"],
        }

        reasons = prior_positive_contamination_reasons(
            candidate,
            history,
            3600,
        )

        if reasons:
            rejected.append(row)
            reasons_count.update(reasons)
        else:
            retained.append(row)

    output_path = DATA_DIR / output_name

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0].keys()),
        )

        writer.writeheader()
        writer.writerows(retained)

    summary["partitions"][partition] = {
        "original_controls": len(rows),
        "retained_controls": len(retained),
        "rejected_controls": len(rejected),
        "rejection_percentage": round(
            100 * len(rejected) / len(rows), 2
        ),
        "rejection_reasons": dict(reasons_count),
        "retained_by_host": dict(
            Counter(
                row["source_computer"]
                for row in retained
            )
        ),
        "rejected_by_host": dict(
            Counter(
                row["source_computer"]
                for row in rejected
            )
        ),
        "output_file": str(output_path),
    }

audit_path = DATA_DIR / "primary_plus_strict_sensitivity_audit.json"

with audit_path.open("w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

print(json.dumps(summary, indent=2))

