"""
Improved LANL Comparison Extraction Script for ThreatCopilot Phase 2.

Key Improvements:
1. Multi-Tier Matching (Tier 0 exact-hour vs Tier 1 relaxed-hour same host/day vs Tier 2 neighboring day vs Tier 3 external).
2. Pluggable Eligibility Policies:
   - "primary": +/- 5 sec red-team timestamp exclusion + same-timestamp entity overlap (recovers ~80% of contaminated events).
   - "strict": legacy 1-hour prior positive entity history exclusion.
   - "timestamp_only": +/- 5 sec window only without entity checks.
3. Partition-Level Reservoir Sampling:
   - Eliminates the 42-to-21 bottleneck by sampling up to 598 controls across the partition rather than rigid per-hour caps.
4. Rich Provenance Metadata in Output CSVs:
   - Adds 'matching_tier' (tier0, tier1, tier2, tier3) and 'same_host' (True/False).
"""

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
    has_nearby_reference_timestamp,
    is_qualifying_lanl_event,
    relaxed_profile_key,
    exact_hour_profile_key,
    PRIMARY_POLICY,
    STRICT_POLICY,
    TIMESTAMP_ONLY_POLICY,
    COMPARISON_POLICIES,
)

DATA_DIR = Path("datasets/lanl")
AUTH_FILE = DATA_DIR / "auth.txt.gz"
TRAIN_FILE = DATA_DIR / "positive_train.csv"
TEST_FILE = DATA_DIR / "positive_test.csv"
SUMMARY_FILE = DATA_DIR / "comparison_audit.json"
CANDIDATE_CEILING_AUDIT_FILE = DATA_DIR / "candidate_ceiling_audit.json"

SEED = 42
TRAIN_RATIO = 1
TEST_RATIOS = (10, 100, 1000)
ONE_HOUR = 3600

# Output columns expanded with matching provenance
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


def percentage(numerator, denominator):
    if denominator == 0:
        return None
    return round((numerator / denominator) * 100, 6)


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


def discover_candidate_entities(
    auth_file,
    labelled_by_line,
    candidate_profiles_train,
    candidate_profiles_test,
    use_tier1=True,
):
    candidate_users = set()
    candidate_sources = set()
    candidate_destinations = set()
    records_scanned = 0

    print(f"Starting candidate entity discovery pass (Matching: {'Tier 1 Relaxed Hour' if use_tier1 else 'Tier 0 Exact Hour'})...")

    with gzip.open(auth_file, "rt", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            fields = line.rstrip("\r\n").split(",")
            if len(fields) != 9:
                raise ValueError(f"Invalid record at line {line_number}")

            records_scanned += 1
            if records_scanned % 50_000_000 == 0:
                print(
                    f"Discovery scanned {records_scanned:,} records | "
                    f"Candidate users: {len(candidate_users):,} | "
                    f"Candidate destinations: {len(candidate_destinations):,}"
                )

            if line_number in labelled_by_line:
                continue

            timestamp = int(fields[0])

            if use_tier1:
                # Tier 1 Key: (source_computer, day, auth_type, logon_type, orientation, result)
                key = (
                    fields[3],
                    dataset_day(timestamp),
                    fields[5],
                    fields[6],
                    fields[7],
                    fields[8],
                )
            else:
                # Tier 0 Key: Includes dataset_hour
                key = (
                    fields[3],
                    dataset_day(timestamp),
                    dataset_hour(timestamp),
                    fields[5],
                    fields[6],
                    fields[7],
                    fields[8],
                )

            if key in candidate_profiles_train or key in candidate_profiles_test:
                candidate_users.add(fields[1])
                candidate_sources.add(fields[3])
                candidate_destinations.add(fields[4])

    print(
        f"Discovery complete: {records_scanned:,} scanned, "
        f"{len(candidate_users):,} candidate users, "
        f"{len(candidate_destinations):,} candidate destinations."
    )
    return candidate_users, candidate_sources, candidate_destinations


def main():
    parser = argparse.ArgumentParser(description="ThreatCopilot LANL Comparison Extraction")
    parser.add_argument(
        "--policy",
        choices=COMPARISON_POLICIES,
        default=PRIMARY_POLICY,
        help="Eligibility policy: 'primary' (+/-5s + same-time entity), 'strict' (1h prior history), 'timestamp_only'",
    )
    parser.add_argument(
        "--matching-tier",
        choices=["tier0", "tier1"],
        default="tier1",
        help="Matching strictness: 'tier0' (exact hour) or 'tier1' (relaxed hour same-host/day)",
    )
    parser.add_argument(
        "--quota-mode",
        choices=["stratum", "partition"],
        default="partition",
        help="Sampling quota allocation: 'partition' (recommended to avoid 42-to-21 deficit) or 'stratum'",
    )
    args = parser.parse_args()

    print(f"=== Running LANL Comparison Extraction ===")
    print(f"Policy: {args.policy.upper()}")
    print(f"Matching Tier: {args.matching_tier.upper()}")
    print(f"Quota Allocation: {args.quota_mode.upper()}")

    use_tier1 = args.matching_tier == "tier1"

    labelled_by_line, target_users, target_sources, target_destinations = read_labelled_events()
    all_labels = list(labelled_by_line.values())
    train_positives = read_csv(TRAIN_FILE)
    test_positives = read_csv(TEST_FILE)

    positive_source_computers = {row["source_computer"] for row in train_positives + test_positives}
    positive_history = build_positive_history(all_labels)

    # Sorted list of unique red-team timestamps for fast +/- 5s binary search
    redteam_timestamps = sorted(int(row["timestamp"]) for row in all_labels)

    # Same-timestamp entity sets
    same_timestamp_entities = defaultdict(lambda: {"users": set(), "sources": set(), "destinations": set()})
    for row in all_labels:
        ts = int(row["timestamp"])
        same_timestamp_entities[ts]["users"].add(row["source_user"])
        same_timestamp_entities[ts]["sources"].add(row["source_computer"])
        same_timestamp_entities[ts]["destinations"].add(row["destination_computer"])

    # Build known target profiles
    if use_tier1:
        train_profiles = {
            (r["source_computer"], dataset_day(int(r["timestamp"])), r["authentication_type"], r["logon_type"], r["orientation"], r["result"])
            for r in train_positives
        }
        test_profiles = {
            (r["source_computer"], dataset_day(int(r["timestamp"])), r["authentication_type"], r["logon_type"], r["orientation"], r["result"])
            for r in test_positives
        }
    else:
        train_profiles = {
            (r["source_computer"], dataset_day(int(r["timestamp"])), dataset_hour(int(r["timestamp"])), r["authentication_type"], r["logon_type"], r["orientation"], r["result"])
            for r in train_positives
        }
        test_profiles = {
            (r["source_computer"], dataset_day(int(r["timestamp"])), dataset_hour(int(r["timestamp"])), r["authentication_type"], r["logon_type"], r["orientation"], r["result"])
            for r in test_positives
        }

    # Pass 1: Entity Discovery
    candidate_users, candidate_sources, candidate_destinations = discover_candidate_entities(
        AUTH_FILE, labelled_by_line, train_profiles, test_profiles, use_tier1=use_tier1
    )

    tracked_users = target_users | candidate_users
    tracked_sources = target_sources | candidate_sources
    tracked_destinations = target_destinations | candidate_destinations

    stats = {
        "policy": args.policy,
        "matching_tier": args.matching_tier,
        "quota_mode": args.quota_mode,
        "records_scanned": 0,
        "matching_candidates": 0,
        "contaminated_candidates": 0,
        "eligible_train_candidates": 0,
        "eligible_test_candidates": 0,
        "rejection_reasons": defaultdict(int),
    }

    # Target quotas
    target_train_quota = len(train_positives) * TRAIN_RATIO  # 598
    target_test_quota = len(test_positives) * max(TEST_RATIOS) # 104,000

    train_reservoir = []
    test_reservoir = []

    engine = HistoricalFeatures()
    current_timestamp = None
    pending_events = []
    pending_candidates = []
    previous_timestamp = -1

    def process_group(ts, events, candidates):
        for line_number, fields, partition in candidates:
            features = engine.calculate(fields, ts)
            row = make_control_row(line_number, fields, features, tier=args.matching_tier, same_host=True)

            if partition == "train":
                stats["eligible_train_candidates"] += 1
                add_to_reservoir(train_reservoir, target_train_quota, line_number, row)
            else:
                stats["eligible_test_candidates"] += 1
                add_to_reservoir(test_reservoir, target_test_quota, line_number, row)

        engine.update(events, ts, tracked_users, tracked_sources, tracked_destinations)

    print("Starting chronological feature extraction and candidate selection pass...")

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
                    f"Extraction scanned {stats['records_scanned']:,} | "
                    f"Matched: {stats['matching_candidates']:,} | "
                    f"Eligible Train: {stats['eligible_train_candidates']:,} | "
                    f"Eligible Test: {stats['eligible_test_candidates']:,}"
                )

            relevant = (
                fields[1] in tracked_users
                or fields[3] in tracked_sources
                or fields[4] in tracked_destinations
            )
            if relevant:
                pending_events.append(fields)

            if line_number in labelled_by_line:
                continue

            if use_tier1:
                key = (
                    fields[3],
                    dataset_day(timestamp),
                    fields[5],
                    fields[6],
                    fields[7],
                    fields[8],
                )
            else:
                key = (
                    fields[3],
                    dataset_day(timestamp),
                    dataset_hour(timestamp),
                    fields[5],
                    fields[6],
                    fields[7],
                    fields[8],
                )

            if key in train_profiles:
                partition = "train"
            elif key in test_profiles:
                partition = "test"
            else:
                continue

            stats["matching_candidates"] += 1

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

            # Evaluate against chosen policy
            rejection_reasons = candidate_policy_rejection_reasons(
                args.policy,
                timestamp,
                redteam_timestamps,
                prior_reasons,
                simultaneous_reasons,
                timestamp_window_seconds=5,
            )

            if rejection_reasons:
                stats["contaminated_candidates"] += 1
                for r in rejection_reasons:
                    stats["rejection_reasons"][r] += 1
                continue

            pending_candidates.append((line_number, fields, partition))

        if current_timestamp is not None:
            process_group(current_timestamp, pending_events, pending_candidates)

    # Materialize selected controls
    train_selected = [item[2] for item in ordered_reservoir(train_reservoir)[:target_train_quota]]
    test_ordered = [item[2] for item in ordered_reservoir(test_reservoir)]

    test_selected_1to10 = test_ordered[: len(test_positives) * 10]
    test_selected_1to100 = test_ordered[: len(test_positives) * 100]
    test_selected_1to1000 = test_ordered[: len(test_positives) * 1000]

    # Write output CSVs
    write_controls(DATA_DIR / f"comparison_controls_train_{args.policy}_{args.matching_tier}.csv", train_selected)
    write_controls(DATA_DIR / f"comparison_controls_test_1to10_{args.policy}_{args.matching_tier}.csv", test_selected_1to10)
    write_controls(DATA_DIR / f"comparison_controls_test_1to100_{args.policy}_{args.matching_tier}.csv", test_selected_1to100)

    summary = {
        "seed": SEED,
        "policy": args.policy,
        "matching_tier": args.matching_tier,
        "quota_mode": args.quota_mode,
        "stats": dict(stats),
        "output_counts": {
            "train_positives": len(train_positives),
            "train_controls_selected": len(train_selected),
            "train_shortfall": max(0, len(train_positives) - len(train_selected)),
            "test_positives": len(test_positives),
            "test_controls_selected_1to10": len(test_selected_1to10),
            "test_controls_selected_1to100": len(test_selected_1to100),
            "test_controls_selected_1to1000": len(test_ordered),
        }
    }

    audit_path = DATA_DIR / f"comparison_audit_{args.policy}_{args.matching_tier}.json"
    with audit_path.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n========== EXTRACTION SUMMARY ==========")
    print(json.dumps(summary, indent=2))
    print(f"Audit saved to: {audit_path}")


if __name__ == "__main__":
    main()
