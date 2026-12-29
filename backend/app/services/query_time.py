"""Explicit IST calendar input; all search boundaries are UTC and half-open."""
import re
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30), name="IST")

def utc_bounds(start, end):
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("Timezone-aware dates are required")
    if start >= end:
        raise ValueError("End must be after start")
    return {"gte": start.astimezone(UTC).isoformat(),
            "lt": end.astimezone(UTC).isoformat()}

def relative_window(name, now=None):
    now = now or datetime.now(UTC)
    if name == "last_24h":
        return utc_bounds(now-timedelta(days=1), now)
    midnight = now.astimezone(IST).replace(hour=0, minute=0, second=0, microsecond=0)
    if name == "today":
        return utc_bounds(midnight, midnight+timedelta(days=1))
    if name == "yesterday":
        return utc_bounds(midnight-timedelta(days=1), midnight)
    raise ValueError("Unsupported time range")

def parse_date(text):
    text = re.sub(r"(?<=\d)(st|nd|rd|th)\b", "", text)
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d/%m/%y", "%d %b %Y", "%d %B %Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=IST)
        except ValueError:
            pass
    raise ValueError("Invalid calendar date")

def clock(text):
    match = re.fullmatch(r"(\d{1,2}):(\d{2})\s*(am|pm)?", text.strip())
    if not match:
        raise ValueError("Invalid clock time")
    h, m, suffix = int(match[1]), int(match[2]), match[3]
    if m > 59:
        raise ValueError("Invalid minute")
    if suffix:
        if not 1 <= h <= 12:
            raise ValueError("AM/PM requires an hour from 1 to 12")
        h = h % 12 + (12 if suffix == "pm" else 0)
    elif h > 23:
        raise ValueError("Invalid hour")
    return h, m

def extract_time_window(query):
    c = r"\d{1,2}:\d{2}(?:\s*(?:am|pm))?"

    d = (
        r"(?:\d{4}-\d{2}-\d{2}"
        r"|\d{1,2}/\d{1,2}/(?:\d{4}|\d{2})"
        r"|\d{1,2}(?:st|nd|rd|th)?\s+[a-z]{3,9}\s+\d{4})"
    )

    separator = r"(?:-|\u2013|\bto\b)"

    patterns = [
        rf"(?:^|\s)(?:from\s+)?(?P<start>{c})\s*{separator}\s*(?P<end>{c})\s*(?:on|,)\s*(?P<day>{d})(?=$|\s)",

        rf"(?:^|\s)(?:on\s+)?(?P<day>{d})\s+(?:from\s+)?(?P<start>{c})\s*{separator}\s*(?P<end>{c})(?=$|\s)",

        rf"(?:^|\s)(?:on\s+)?(?P<day>{d})(?=$|\s)",
    ]

    for pattern in patterns:
        match = re.search(pattern, query)

        if not match:
            continue

        day = parse_date(match["day"])

        if match.groupdict().get("start"):
            sh, sm = clock(match["start"])
            eh, em = clock(match["end"])

            start = day.replace(hour=sh, minute=sm)
            end = day.replace(hour=eh, minute=em)

        else:
            start = day
            end = day + timedelta(days=1)

        remainder = (
            query[:match.start()] + " " + query[match.end():]
        ).strip()

        return remainder, utc_bounds(start, end)

    matches = list(re.finditer(
        r"\b(today|yesterday|last\s+24(?:\s*(?:hours?|h))?)\b",
        query,
    ))

    if len(matches) > 1:
        raise ValueError("Select one time window")

    if matches:
        match = matches[0]

        name = (
            "last_24h"
            if match[0].startswith("last")
            else match[0]
        )

        remainder = (
            query[:match.start()] + " " + query[match.end():]
        ).strip()

        return remainder, relative_window(name)

    return query, None
