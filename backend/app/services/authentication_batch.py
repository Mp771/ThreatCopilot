"""Batch feature implementation copied from the verified LANL extractor.
The original extractor and frozen artifacts are intentionally unchanged.
"""
from collections import defaultdict, deque
from itertools import groupby
import hashlib
import json
from app.schemas.authentication_batch import FEATURE_CONTRACT, BatchCandidate, AuthenticationBatchResponse
from app.services.ml_inference import score_batch, ModelUnavailableError

FIVE_MINUTES = 300
ONE_HOUR = 3600

def prune_history(history, cutoff):
    while history and history[0][0] < cutoff:
        history.popleft()

class HistoricalFeatures:

    def __init__(self):
        self.user_history = defaultdict(deque)
        self.source_history = defaultdict(deque)
        self.destination_history = defaultdict(deque)

    def calculate(self, fields, timestamp):
        source_user = fields[1]
        source_computer = fields[3]
        destination_computer = fields[4]

        cutoff_1h = timestamp - ONE_HOUR
        cutoff_5m = timestamp - FIVE_MINUTES

        # User history:
        # (timestamp, destination_computer, result)
        user_events = self.user_history[source_user]
        prune_history(user_events, cutoff_1h)

        user_count_5m = sum(
            1 for event in user_events
            if event[0] >= cutoff_5m
        )

        user_count_1h = len(user_events)

        user_failures_1h = sum(
            1 for event in user_events
            if event[2].lower() in ("fail", "failure")
        )

        user_unique_destinations = len({
            event[1] for event in user_events
        })

        # Source computer history:
        # (timestamp, result)
        source_events = self.source_history[source_computer]
        prune_history(source_events, cutoff_1h)

        source_count_5m = sum(
            1 for event in source_events
            if event[0] >= cutoff_5m
        )

        source_count_1h = len(source_events)

        source_failures_1h = sum(
            1 for event in source_events
            if event[1].lower() in ("fail", "failure")
        )

        # Destination history:
        # (timestamp, source_user)
        destination_events = self.destination_history[
            destination_computer
        ]
        prune_history(destination_events, cutoff_1h)

        destination_count_1h = len(destination_events)

        destination_unique_users = len({
            event[1] for event in destination_events
        })

        return {
            "user_auth_count_5m": user_count_5m,
            "user_auth_count_1h": user_count_1h,
            "user_failure_count_1h": user_failures_1h,
            "user_unique_destinations_1h": user_unique_destinations,
            "source_auth_count_5m": source_count_5m,
            "source_auth_count_1h": source_count_1h,
            "source_failure_count_1h": source_failures_1h,
            "destination_auth_count_1h": destination_count_1h,
            "destination_unique_source_users_1h": destination_unique_users,
        }

    def update(self, events, timestamp, target_users,
               target_sources, target_destinations):

        cutoff = timestamp - ONE_HOUR

        for fields in events:
            source_user = fields[1]
            result = fields[8]
            source_computer = fields[3]
            destination_computer = fields[4]

            if source_user in target_users:
                history = self.user_history[source_user]
                prune_history(history, cutoff)
                history.append((
                    timestamp,
                    destination_computer,
                    result,
                ))

            if source_computer in target_sources:
                history = self.source_history[source_computer]
                prune_history(history, cutoff)
                history.append((
                    timestamp,
                    result,
                ))

            if destination_computer in target_destinations:
                history = self.destination_history[destination_computer]
                prune_history(history, cutoff)
                history.append((
                    timestamp,
                    source_user,
                ))

def fields_for(event):
    return [str(event.timestamp), event.source_user, event.destination_user,
            event.source_computer, event.destination_computer, event.authentication_type,
            event.logon_type, event.orientation, event.result]


def compatible(event):
    # Restrict scoring to the exact training-positive profile. All supplied
    # observations, including other profiles and failures, enter history.
    return (event.authentication_type, event.logon_type, event.orientation, event.result) == (
        "NTLM", "Network", "LogOn", "Success"
    )


def score_submitted_batch(payload):
    """Isolated, stateless batch inference using observed history only."""
    events = payload.events
    first, last = events[0].timestamp, events[-1].timestamp
    earliest = first + ONE_HOUR
    canonical = json.dumps({"feature_contract": FEATURE_CONTRACT, "dataset": payload.dataset,
                            "time_basis": payload.time_basis,
                            "events": [e.model_dump() for e in events]},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    engine = HistoricalFeatures()
    targets = [event for event in events if compatible(event) and event.timestamp >= earliest]
    users = {e.source_user for e in targets}
    sources = {e.source_computer for e in targets}
    destinations = {e.destination_computer for e in targets}
    selected, vectors = [], []
    skipped_warmup = skipped_profile = 0
    for timestamp, group in groupby(events, key=lambda e: e.timestamp):
        current = list(group)
        fields = [fields_for(e) for e in current]
        for event, row in zip(current, fields):
            if not compatible(event):
                skipped_profile += 1
            elif timestamp < earliest:
                skipped_warmup += 1
            else:
                selected.append(event)
                vectors.append(engine.calculate(row, timestamp))
        engine.update(fields, timestamp, users, sources, destinations)

    assessments = score_batch(payload.model, vectors) if vectors else []
    if len(assessments) != len(vectors):
        raise ModelUnavailableError("Incomplete batch inference")
    candidates = []
    for index, (event, features, assessment) in enumerate(zip(selected, vectors, assessments)):
        candidates.append(BatchCandidate(
            candidate_id=f"batch:{fingerprint}:{payload.model}:{index+1}",
            event=event, features=features, assessment=assessment,
        ))
    # Chronological input order is the stable tie breaker (Python stable sort).
    candidates.sort(key=lambda c: -c.assessment.risk_score)
    return AuthenticationBatchResponse(
        dataset=payload.dataset, time_basis=payload.time_basis, batch_sha256=fingerprint,
        model=payload.model, events_received=len(events), first_timestamp=first, last_timestamp=last,
        earliest_scoring_timestamp=earliest, skipped_warmup=skipped_warmup,
        skipped_profile=skipped_profile, events_scored=len(candidates),
        events_flagged=sum(c.assessment.flagged for c in candidates), candidates=candidates,
        limitations=[
            "Scores use only the supplied batch; coverage and completeness of prior observations are not verified.",
            "The first observed hour is warm-up; only NTLM / Network / LogOn / Success events are scored.",
            "Uncalibrated experimental scores are review priorities, not probabilities of maliciousness.",
            "This submission is not an independent evaluation and has no verified ground truth.",
            "Batch candidates are transient and separate from frozen LANL replay and saved investigations.",
        ],
    )
