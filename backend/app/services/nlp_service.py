"""Deterministic parser. Only completed retrievals commit legacy session context."""
import re
from collections import OrderedDict
from copy import deepcopy
from threading import RLock
from app.services.query_time import extract_time_window

GREETINGS = {"hi","hii","hiii","hello","hey","hi there","hey there","good morning","good evening"}
SESSION_CONTEXT = OrderedDict()
_LOCK = RLock()
MAX_SESSIONS = 1024
FIELDS = ("event","protocol","user","time_range","threshold")
WORDS = set("show find me all any the security event events log logs login logins attempt attempts authentication auth detected detection failed failure failures vpn ssh malware brute force".split())

def normalize(query):
    query = query.lower().strip().strip(" ?!.'\"")
    return " ".join(query.replace("today's","today").replace("yesterday's","yesterday").split())

def is_chat_query(query):
    return normalize(query) in GREETINGS

def unsupported(msg=None):
    return {"intent":"unsupported","message":msg or (
        "Unsupported or ambiguous security query. Try 'show failed VPN logins' "
        "or 'show SSH failures on 2026-02-17'.")}

def empty_filters():
    return dict.fromkeys(FIELDS)

def remember_context(session_id, parsed):
    if parsed.get("intent") != "investigation":
        return
    with _LOCK:
        SESSION_CONTEXT[session_id] = {k:deepcopy(parsed.get(k)) for k in FIELDS}
        SESSION_CONTEXT.move_to_end(session_id)
        while len(SESSION_CONTEXT)>MAX_SESSIONS:
            SESSION_CONTEXT.popitem(last=False)

def parse_query(nl_query, session_id="default", *, previous=None):
    """Pure interpretation with optional persisted previous context."""
    q = normalize(nl_query)
    if q in GREETINGS:
        return {"intent":"chat","message":"Hello! Ask about VPN or SSH failures, malware events or failed-login thresholds."}
    if not q or len(q)>500:
        return unsupported()
    try:
        rest, window = extract_time_window(q)
    except ValueError as exc:
        return unsupported(f"Invalid date or time filter: {exc}.")
    rest = " ".join(rest.split())
    result = empty_filters()
    if not rest and window:
        if previous is None:
            with _LOCK:
                previous = deepcopy(SESSION_CONTEXT.get(session_id,{}))
        result.update({k:deepcopy(previous.get(k)) for k in FIELDS})
    else:
        threshold = re.search(r"\bmore than (\d+)\b",rest)
        if threshold:
            number = int(threshold[1])
            if number>1000000:
                return unsupported("Threshold outside supported range.")
            result["threshold"] = number
            rest = (rest[:threshold.start()]+" "+rest[threshold.end():]).strip()
        rest = " ".join(rest.split())
        words = set(rest.split())
        if not words or not words.issubset(WORDS):
            return unsupported()
        protocols = words & {"vpn","ssh"}
        if len(protocols)>1:
            return unsupported("Select one protocol.")
        if protocols:
            result["protocol"] = next(iter(protocols))
        brute = bool(re.search(r"\bbrute force\b",rest))
        if words & {"brute","force"} and not brute:
            return unsupported()
        failed = bool(words & {"failure","failures","failed"}) or brute
        if failed and "malware" in words:
            return unsupported("Select one event category.")
        if failed:
            result["event"] = "failure"
        elif "malware" in words:
            result["event"] = "malware_detected"
        if not result["event"] and not result["protocol"]:
            if not re.fullmatch(r"(?:(?:show|find)(?: me)? )?(?:all |any )?(?:security )?(?:logs|events)",rest):
                return unsupported()
        if result["threshold"] is not None and result["event"]!="failure":
            return unsupported("Threshold analysis requires failed-login events.")
    result["time_range"] = window
    return {**result,"intent":"investigation"}
