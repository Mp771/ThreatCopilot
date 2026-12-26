import csv
from functools import lru_cache

from app.services.ml_inference import (
    BACKEND_DIR,
    FEATURE_COLUMNS,
    score_batch,
)


DATA_DIR = BACKEND_DIR / "datasets" / "lanl"

REPLAY_FILES = (
    "positive_test.csv",
    "comparison_controls_test_1to10_primary_tier1.csv",
)

EVENT_FIELDS = (
    "source_user",
    "destination_user",
    "source_computer",
    "destination_computer",
    "authentication_type",
    "logon_type",
    "orientation",
    "result",
)


@lru_cache(maxsize=1)
def load_replay_events():

    events = []
    seen = set()

    for filename in REPLAY_FILES:

        with (DATA_DIR / filename).open(
            encoding="utf-8-sig",
            newline="",
        ) as handle:

            for row in csv.DictReader(handle):

                line_number = int(row["line_number"])

                if line_number in seen:
                    raise ValueError(
                        "Duplicate replay event identifier"
                    )

                seen.add(line_number)

                event = {
                    "event_id": f"lanl-auth:{line_number}",
                    "line_number": line_number,
                    "dataset_timestamp": int(row["timestamp"]),
                    "time_basis": "lanl_relative_seconds",
                    "dataset": "LANL-2015",
                    "event_category": "authentication",
                    **{
                        key: row[key]
                        for key in EVENT_FIELDS
                    },
                    "features": {
                        key: int(row[key])
                        for key in FEATURE_COLUMNS
                    },
                }

                events.append(event)

    events.sort(
        key=lambda event: (
            event["dataset_timestamp"],
            event["line_number"],
        )
    )

    return tuple(events)


def replay_authentication(
    model_name,
    limit=50,
    flagged_only=False,
):

    events = load_replay_events()

    scores = score_batch(
        model_name,
        [event["features"] for event in events],
    )

    candidates = []

    for event, score in zip(events, scores):

        if flagged_only and not score.flagged:
            continue

        candidates.append({
            "candidate_id": (
                f"{model_name}:{event['event_id']}"
            ),
            "alert_type": "Authentication ML Candidate",
            "event": event,
            "assessment": score.model_dump(),
            "investigation_status": "pending",
        })

    candidates.sort(
        key=lambda item: (
            -item["assessment"]["risk_score"],
            item["event"]["dataset_timestamp"],
            item["event"]["line_number"],
        )
    )

    return {
        "mode": "offline_precomputed_feature_replay",
        "cohort": "lanl_primary_tier1_test",
        "independent_evaluation": False,
        "model": model_name,
        "events_scored": len(events),
        "events_flagged": sum(
            score.flagged for score in scores
        ),
        "matching_candidates": len(candidates),
        "returned_candidates": min(
            limit, len(candidates)
        ),
        "candidates": candidates[:limit],
    }
