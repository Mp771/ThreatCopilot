import argparse
import csv
import gzip
import hashlib
import heapq
import json
from collections import defaultdict
from pathlib import Path
from typing import Sequence, Any

from extract_lanl_features import (
    AUTH_COLUMNS,
    FEATURE_COLUMNS,
    HistoricalFeatures,
    read_labelled_events,
    validate_target_record,
)
from app.services.ingestion.lanl_comparison import (
    dataset_day,
    dataset_hour,
    prior_positive_contamination_reasons,
    candidate_policy_rejection_reasons,
    is_qualifying_lanl_event,
    PRIMARY_POLICY,
    STRICT_POLICY,
    TIMESTAMP_ONLY_POLICY,
    COMPARISON_POLICIES,
)

DATA_DIR = Path("datasets/lanl")
AUTH_FILE = DATA_DIR / "auth.txt.gz"
TRAIN_FILE = DATA_DIR / "positive_train.csv"
TEST_FILE = DATA_DIR / "positive_test.csv"

SEED = 42
TRAIN_TARGET = 598
ONE_HOUR = 3600

IMPROVED_OUTPUT_COLUMNS = [
    "line_number",
    *AUTH_COLUMNS,
    "ground_truth_label",
    "label_confidence",
    "matching_method",
    "matching_tier",
    "same_host",
    "redteam_reference_key",
    *FEATURE_COLUMNS,
]


def read_csv(path):
    with path.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def stable_priority(line_number):
    value = f"{SEED}:{line_number}".encode("utf-8")
    return int(hashlib.sha256(value).hexdigest(), 16)


def add_to_reservoir(reservoir, quota, line_number, row):
    if quota <= 0:
        return
    priority = stable_priority(line_number)
    item = (-priority, -line_number, row)

    if len(reservoir) < quota:
        heapq.heappush(reservoir, item)
    elif item[:2] > reservoir[0][:2]:
        heapq.heapreplace(reservoir, item)


def ordered_reservoir(reservoir):
    return sorted(reservoir, key=lambda item: (-item[0], -item[1]))


def make_control_row(line_number, fields, features, tier="tier1", same_host=True):
    row = dict(zip(AUTH_COLUMNS, fields))
    row.update({
        "line_number": line_number,
        "ground_truth_label": "unlabelled_control",
        "label_confidence": "provisional",
        "matching_method": f"matched_unlabelled_{tier}",
        "matching_tier": tier,
        "same_host": str(same_host).lower(),
        "redteam_reference_key": "",
    })
    row.update(features)
    return row


def write_controls(path, rows):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=IMPROVED_OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def build_positive_history(rows):
    history = {
        "source_users": defaultdict(list),
        "source_computers": defaultdict(list),
        "destination_computers": defaultdict(list),
    }
    for row in rows:
        timestamp = int(row["timestamp"])
        history["source_users"][row["source_user"]].append(timestamp)
        history["source_computers"][row["source_computer"]].append(timestamp)
        history["destination_computers"][row["destination_computer"]].append(timestamp)

    for entity_map in history.values():
        for timestamps in entity_map.values():
            timestamps.sort()
    return history


def main():
    parser = argparse.ArgumentParser(description="Multi-Tier Scaled LANL Comparison Extraction")
    parser.add_argument("--policy", default=PRIMARY_POLICY, choices=COMPARISON_POLICIES)
    parser.add_argument("--test-ratio", type=int, default=10, choices=[10, 100, 1000], help="Test ratio multiplier: 10 (1,040), 100 (10,400), or 1000 (104,000)")
    args = parser.parse_args()

    print(f"=== Multi-Tier Scaled LANL Extraction ===")
    print(f"Contamination Policy: {args.policy.upper()}")
    print(f"Test Ratio Target: 1:{args.test_ratio}")

    labelled_by_line, target_users, target_sources, target_destinations = read_labelled_events()
    all_labels = list(labelled_by_line.values())
    train_positives = read_csv(TRAIN_FILE)
    test_positives = read_csv(TEST_FILE)

    positive_source_computers = {row["source_computer"] for row in train_positives + test_positives}
    positive_history = build_positive_history(all_labels)
    redteam_timestamps = sorted(int(row["timestamp"]) for row in all_labels)

    max_train_timestamp = max(int(r["timestamp"]) for r in train_positives)  # Day 20 (1,780,222)
    min_test_timestamp = min(int(r["timestamp"]) for r in test_positives)    # Day 21 (1,781,202)

    train_days = {dataset_day(int(r["timestamp"])) for r in train_positives}
    test_days = {dataset_day(int(r["timestamp"])) for r in test_positives}

    same_timestamp_entities = defaultdict(lambda: {"users": set(), "sources": set(), "destinations": set()})
    for row in all_labels:
        ts = int(row["timestamp"])
        same_timestamp_entities[ts]["users"].add(row["source_user"])
        same_timestamp_entities[ts]["sources"].add(row["source_computer"])
        same_timestamp_entities[ts]["destinations"].add(row["destination_computer"])

    target_train_quota = TRAIN_TARGET  # 598
    target_test_quota = len(test_positives) * args.test_ratio  # 1,040 / 10,400 / 104,000

    # Separate reservoirs by tier to prioritize same-host controls first
    train_tier1_res = []  # Same host, same day
    train_tier2_res = []  # Same host, day +/- 1
    train_tier3_res = []  # External host fallback

    test_tier1_res = []
    test_tier2_res = []
    test_tier3_res = []

    tracked_users = set(target_users)
    tracked_sources = set(target_sources)
    tracked_destinations = set(target_destinations)

    stats = {
        "records_scanned": 0,
        "eligible_train_tier1": 0,
        "eligible_train_tier2": 0,
        "eligible_train_tier3": 0,
        "eligible_test_tier1": 0,
        "eligible_test_tier2": 0,
        "eligible_test_tier3": 0,
        "contaminated": 0,
    }

    engine = HistoricalFeatures()
    current_timestamp = None
    pending_events = []
    pending_candidates = []
    previous_timestamp = -1

    def process_group(ts, events, candidates):
        for line_number, fields, partition, tier, same_host in candidates:
            features = engine.calculate(fields, ts)
            row = make_control_row(line_number, fields, features, tier=tier, same_host=same_host)

            if partition == "train":
                if tier == "tier1":
                    add_to_reservoir(train_tier1_res, target_train_quota, line_number, row)
                elif tier == "tier2":
                    add_to_reservoir(train_tier2_res, target_train_quota, line_number, row)
                elif tier == "tier3":
                    add_to_reservoir(train_tier3_res, target_train_quota, line_number, row)
            else:
                if tier == "tier1":
                    add_to_reservoir(test_tier1_res, target_test_quota, line_number, row)
                elif tier == "tier2":
                    add_to_reservoir(test_tier2_res, target_test_quota, line_number, row)
                elif tier == "tier3":
                    add_to_reservoir(test_tier3_res, target_test_quota, line_number, row)

        engine.update(events, ts, tracked_users, tracked_sources, tracked_destinations)

    print("Executing scaled extraction pass across auth.txt.gz...")

    with gzip.open(AUTH_FILE, "rt", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            fields = line.rstrip("\r\n").split(",")
            if len(fields) != 9:
                continue

            timestamp = int(fields[0])
            if timestamp < previous_timestamp:
                raise ValueError(f"Ordering violation at line {line_number}")

            if current_timestamp is not None and timestamp != current_timestamp:
                process_group(current_timestamp, pending_events, pending_candidates)
                pending_events = []
                pending_candidates = []

            current_timestamp = timestamp
            previous_timestamp = timestamp
            stats["records_scanned"] += 1

            if stats["records_scanned"] % 50_000_000 == 0:
                print(
                    f"Scanned {stats['records_scanned']:,} | "
                    f"Train T1: {len(train_tier1_res)} T2: {len(train_tier2_res)} T3: {len(train_tier3_res)} | "
                    f"Test T1: {len(test_tier1_res)} T2: {len(test_tier2_res)} T3: {len(test_tier3_res)}"
                )

            if fields[1] in tracked_users or fields[3] in tracked_sources or fields[4] in tracked_destinations:
                pending_events.append(fields)

            if line_number in labelled_by_line:
                continue

            # Target matching profile
            if fields[5] != "NTLM" or fields[6] != "Network" or fields[7] != "LogOn" or fields[8] not in ("Success", "Fail"):
                continue

            day = dataset_day(timestamp)
            src_comp = fields[3]
            is_same_host = src_comp in positive_source_computers

            # Chronological partition separation
            if timestamp <= max_train_timestamp:
                partition = "train"
                partition_days = train_days
            elif timestamp >= min_test_timestamp:
                partition = "test"
                partition_days = test_days
            else:
                continue

            # Matching Tier assignment
            if is_same_host and day in partition_days:
                tier = "tier1"
            elif is_same_host and any(abs(day - d) <= 1 for d in partition_days):
                tier = "tier2"
            else:
                tier = "tier3"

            # Contamination checks under Primary Policy
            candidate = {
                "timestamp": timestamp,
                "source_user": fields[1],
                "source_computer": fields[3],
                "destination_computer": fields[4],
            }
            prior_reasons = prior_positive_contamination_reasons(candidate, positive_history, ONE_HOUR)
            simultaneous = same_timestamp_entities.get(timestamp)
            simultaneous_reasons = []
            if simultaneous:
                if fields[1] in simultaneous["users"]:
                    simultaneous_reasons.append("source_user")
                if fields[3] in simultaneous["sources"]:
                    simultaneous_reasons.append("source_computer")
                if fields[4] in simultaneous["destinations"]:
                    simultaneous_reasons.append("destination_computer")

            rejection_reasons = candidate_policy_rejection_reasons(
                args.policy, timestamp, redteam_timestamps, prior_reasons, simultaneous_reasons, timestamp_window_seconds=5
            )
            if rejection_reasons:
                stats["contaminated"] += 1
                continue

            if partition == "train":
                stats[f"eligible_train_{tier}"] += 1
            else:
                stats[f"eligible_test_{tier}"] += 1

            pending_candidates.append((line_number, fields, partition, tier, is_same_host))

        if current_timestamp is not None:
            process_group(current_timestamp, pending_events, pending_candidates)

    # Waterfall Materialization: Fill Tier 1 first -> fallback to Tier 2 -> fallback to Tier 3
    def assemble_waterfall(t1_res, t2_res, t3_res, quota):
        t1_items = [item[2] for item in ordered_reservoir(t1_res)]
        t2_items = [item[2] for item in ordered_reservoir(t2_res)]
        t3_items = [item[2] for item in ordered_reservoir(t3_res)]

        selected = []
        selected.extend(t1_items[:quota])
        needed = quota - len(selected)

        if needed > 0:
            selected.extend(t2_items[:needed])
            needed = quota - len(selected)

        if needed > 0:
            selected.extend(t3_items[:needed])

        return selected

    final_train_controls = assemble_waterfall(train_tier1_res, train_tier2_res, train_tier3_res, target_train_quota)
    final_test_controls = assemble_waterfall(test_tier1_res, test_tier2_res, test_tier3_res, target_test_quota)

    out_train_path = DATA_DIR / "comparison_controls_train_scaled_1to1.csv"
    out_test_path = DATA_DIR / f"comparison_controls_test_scaled_1to{args.test_ratio}.csv"

    write_controls(out_train_path, final_train_controls)
    write_controls(out_test_path, final_test_controls)

    def count_tiers(rows):
        c = defaultdict(int)
        for r in rows:
            c[r["matching_tier"]] += 1
        return dict(c)

    summary = {
        "policy": args.policy,
        "seed": SEED,
        "targets": {
            "train_positives": TRAIN_TARGET,
            "train_quota": target_train_quota,
            "test_positives": len(test_positives),
            "test_quota": target_test_quota,
        },
        "achieved": {
            "train_controls_total": len(final_train_controls),
            "train_by_tier": count_tiers(final_train_controls),
            "train_shortfall": max(0, target_train_quota - len(final_train_controls)),
            "test_controls_total": len(final_test_controls),
            "test_by_tier": count_tiers(final_test_controls),
            "test_shortfall": max(0, target_test_quota - len(final_test_controls)),
        },
        "raw_stats": stats,
    }

    audit_path = DATA_DIR / f"scaled_comparison_audit_1to{args.test_ratio}.json"
    with audit_path.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n========== SCALED EXTRACTION SUMMARY ==========")
    print(json.dumps(summary, indent=2))
    print(f"Training controls: {out_train_path} ({len(final_train_controls)} rows)")
    print(f"Testing controls:  {out_test_path} ({len(final_test_controls)} rows)")


if __name__ == "__main__":
    main()
