UNKNOWN_MAPPING = {"technique": "Unknown", "name": "Unmapped", "tactic": "Unknown"}


def map_alert(alert_type: str, evidence: dict | None = None) -> dict:
    # Current sensors establish socket observations only. No validated
    # behavioral detector exists for service discovery or password guessing.
    return UNKNOWN_MAPPING.copy()
