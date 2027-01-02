"""Read-only conversation intents. Existing send_turn owns auth, lock and persistence."""
from collections import Counter
from datetime import datetime, timezone, timedelta
import math
import re

MODELS = ("xgboost", "random_forest", "logistic_regression")
MODEL = r"(xgboost|xgb|random forest|random_forest|rf|logistic regression|logistic_regression|lr)"
REPORT_QUERIES = ("report", "generate report", "generate a report", "generate an investigation report",
                  "generate investigation report", "create report", "create a report",
                  "download report", "export report", "summary", "summarize this")
BATCH_CID = r"batch:[a-f0-9]{64}:(?:xgboost|random_forest|logistic_regression):[1-9]\d{0,3}"
CID = r"(?:xgboost|random_forest|logistic_regression):lanl-auth:[1-9]\d{0,17}"


def clean(query):
    text = re.sub(r"^(?:hi+|hello|hey)[,.!\s]+(?=\w)", "", query.strip(), flags=re.I)
    return re.sub(r"^show malware events[?.!]*$", "Show malware detected events", text, flags=re.I)


def answer(source, text, targets=None, **fields):
    return dict(intent="workspace", source=source, retrieval_status="success",
                summary=source+"\n"+text, targets=targets or [], **fields)


def issue(text):
    return dict(intent="workspace", source="Workspace", retrieval_status="failed",
                summary=text, targets=[])


def replay(model, n, flagged):
    from app.services.authentication_replay import replay_authentication
    return replay_authentication(model, n, flagged)


def ranked(model, n, flagged):
    if not 1 <= n <= 25:
        return issue("Choose between 1 and 25 candidates. Larger lists are available in ML prioritization.")
    d = replay(model, n, flagged)
    rows = d["candidates"]
    if (d["model"] != model or d["events_scored"] != 434 or d["independent_evaluation"] is not False
            or d["mode"] != "offline_precomputed_feature_replay" or d["cohort"] != "lanl_primary_tier1_test"
            or d["returned_candidates"] != len(rows) or len(rows) != min(n, d["matching_candidates"])
            or d["matching_candidates"] != (d["events_flagged"] if flagged else 434)):
        raise ValueError("Unexpected cohort")
    lines = [f"{model} · 434 scored · {d['events_flagged']} flagged · {len(rows)} shown",
             "Offline replay. Scores are uncalibrated. Flags indicate review priority only."]
    ids = []
    last = 1.0
    for i, row in enumerate(rows, 1):
        a, event, cid = row["assessment"], row["event"], row["candidate_id"]
        score = a["risk_score"]
        if (not re.fullmatch(CID, cid) or cid != model+":"+event["event_id"] or cid in ids
                or a["model"] != model or not math.isfinite(score) or not 0 <= score <= last
                or a["flagged"] != (score >= a["decision_threshold"]) or (flagged and not a["flagged"])):
            raise ValueError("Unexpected candidate")
        ids.append(cid)
        last = score
        lines.append(f"{i}. {event['source_user']} · {event['source_computer']} → {event['destination_computer']} · {score:.4f} · {'flagged' if a['flagged'] else 'below threshold'} · {cid}")
    return answer("LANL authentication", "\n".join(lines), ids, replay=d)


def alerts():
    from app.routes.network import get_alerts
    rows = [r.model_dump(mode="json") for r in get_alerts()[:10]]
    lines = ["Recent rule matches, up to 10. Analyst review required." if rows else "No saved alerts returned."]
    for i, r in enumerate(rows, 1):
        lines.append(f"{i}. Alert #{r['id']} · {r['alert_type']} · {r['severity']} · {r['connection_count']} observations · {r['created_at']} (server)")
    return answer("Stored network alerts", "\n".join(lines), [str(r["id"]) for r in rows], alerts=rows)


def search(**kw):
    from app.routes.network import _live_search
    return _live_search(**kw)


def sockets(minutes, established, port, top):
    if port is not None and not 1 <= port <= 65535:
        return issue("Choose a port between 1 and 65535.")
    end = datetime.now(timezone.utc)
    start = end - timedelta(minutes=minutes)
    window = {"gte": start.isoformat(), "lte": end.isoformat()}
    d = search(size=500, track_total_hits=True, sort=[{"@timestamp":{"order":"desc"}}],
               query={"range":{"@timestamp":window}})
    if d.get("timed_out") or d.get("_shards", {}).get("failed"):
        return issue("Incomplete live search. Retry before drawing conclusions.")
    hits = d["hits"]
    count = hits.get("total")
    rows = [h["_source"] for h in hits["hits"]]
    partial = (count.get("relation") != "eq" or count.get("value") != len(rows)) if isinstance(count,dict) else count != len(rows)
    matches = [r for r in rows if (not established or r.get("status")=="ESTABLISHED")
               and (port is None or port in (r.get("local_port"),r.get("remote_port")))]
    scope = "established" if established else "all states"
    if port is not None:
        scope += f", local or remote port {port}"
    lines = [f"Last {minutes} min · {scope} · {len(matches)} matched among {len(rows)} examined.",
             f"UTC {window['gte']} to {window['lte']}"]
    if partial:
        lines.append("Partial results. Filters and counts cover only the newest 500 returned observations.")
    if matches:
        lines.append("Newest match (UTC) "+matches[0]["@timestamp"])
        groups = Counter(r.get("remote_ip") for r in matches if r.get("remote_ip"))
        if top:
            lines.append("Most observed remote IPs · "+(", ".join(f"{ip} ({n})" for ip,n in groups.most_common(5)) or "none recorded"))
        else:
            lines.extend(f"{r['@timestamp']} · {r.get('local_ip')} / {r.get('local_port')} → {r.get('remote_ip') or '—'} / {r.get('remote_port') or '—'} · {r.get('status')}" for r in matches[:5])
    else:
        lines.append("Check monitoring status and capture time. An empty result cannot establish safety.")
    lines.append("Stored host socket snapshots can repeat. This query did not start capture.")
    return answer("Live network · stored snapshots", "\n".join(lines), window=window, partial=partial)


def investigate(target):
    from app.routes.grounded_investigation import (InvestigationRequest,
        investigate_authentication_endpoint, investigate_network_endpoint)
    from fastapi.encoders import jsonable_encoder
    req = InvestigationRequest(mode="deterministic")
    if target.isdigit():
        data = investigate_network_endpoint(int(target),req)
    else:
        data = investigate_authentication_endpoint(target,req)
    return jsonable_encoder(data)


def report(target, question="", saved=None):
    network = bool(re.fullmatch(r"[1-9]\d{0,9}",target))
    submitted = bool(re.fullmatch(BATCH_CID,target))
    if not network and not submitted and not re.fullmatch(CID,target):
        return issue("Select a saved alert or authentication candidate.")
    if submitted and saved is None:
        return issue("Select an owner-authorized submitted candidate first.")
    d = saved if saved is not None else investigate(target)
    p = d["evidence_package"]
    kind, key = ("network","alert_id") if network else ("authentication","candidate_id")
    if d["generation_status"] != "deterministic" or p["evidence_modality"] != kind or str(p[key]) != target:
        raise ValueError("Evidence mismatch")
    title = "Network alert #"+target if network else ("Submitted authentication · " if submitted else "LANL · ")+target
    lines = [f"Deterministic · {p['retrieval_status']} · {d['supported_claims']}/{d['total_claims']} claims supported"]
    if saved is not None:
        lines.append("Using the saved investigation and its original evidence window.")
    verified = [v for v in d["verified_observations"] if not v.startswith("retrieved_event_identifiers")]
    if question in REPORT_QUERIES:
        lines.append("Investigation report ready. Use Download report TXT for a readable copy or JSON for the complete evidence and verification decisions.")
    elif question.startswith("why"):
        if network:
            lines.append("The stored rule is " + p.get("alert_type", "the recorded detection rule") +
                         ". Its observation count can include repeated sockets.")
            lines.extend(v for v in verified if v.startswith(("Stored detection count", "retrieved_network_record_count", "observed_destination_ports", "connection_status_counts")))
        else:
            lines.append("The flag compares the recorded score with the decision threshold. Feature contributions are unavailable.")
            lines.extend(v for v in verified if v.startswith(("experimental_risk_score", "decision_threshold", "flagged_status")))
    elif "historical features" in question:
        lines.append("Calculated prior submitted authentication features:" if submitted else "Precomputed prior authentication features:")
        lines.extend(v for v in verified if v.startswith(("user_", "source_auth_count", "source_failure_count", "destination_auth_count", "destination_unique_source_users")))
    elif "evidence" in question:
        lines.append("Expand Evidence and claim verification below for verified observations, fact IDs and provenance.")
    elif question.startswith("is this"):
        lines.append("The available evidence does not establish malicious intent. Independent corroboration is required.")
    else:
        if network and p.get("alert_type"):
            lines.append("Stored rule · "+p["alert_type"])
        prefixes = ("Stored detection count", "retrieved_network_record_count", "observed_destination_ports") if network else ("source_user is", "source_computer is", "destination_computer is", "experimental_risk_score", "decision_threshold", "flagged_status")
        lines.extend(v for v in verified if v.startswith(prefixes))
        lines.append("Expand the investigation details for all verified observations and limitations.")
    if not question.startswith("is this"):
        lines.append("The available evidence does not establish malicious intent.")
    return answer(title, "\n".join(lines), [target], investigation=d)


def report_batch(target, question, owner):
    if type(owner) is not int:
        return issue("Submitted candidate not found.")
    from app.services.batch_evidence import investigate_saved_batch
    from fastapi.encoders import jsonable_encoder
    data = jsonable_encoder(investigate_saved_batch(owner,target))
    return report(target,question,data)


def route(query, previous, owner=None):
    q = " ".join(clean(query).lower().split()).strip(" .!?")
    q = re.sub(r"^please ", "", q)
    q = re.sub(r"^(?:please )?(?:show|list|get|display|give)(?: me)? (?:the )?", "", q)
    old = previous.get("workspace", {})
    ids = old.get("targets", [])
    ranking = old.get("ranking",ids)
    if q in ("recent alerts","latest alerts","alerts","network alerts","recent network alerts","live alerts"):
        return alerts()
    if q in ("monitoring status","live monitoring status","is monitoring running"):
        from app.routes.network import monitoring_status
        s = monitoring_status()
        return answer("Live monitoring", f"{s['state']} · {s['cycles_completed']} completed cycles · retention " +
                      (f"{s['retention_days']} days" if s["retention_enabled"] else "disabled"))
    m = re.fullmatch(r"(?:investigate|explain|review|open)?\s*(?:network )?alert\s*#?([1-9]\d{0,9})", q)
    if m:
        return report(m[1])
    submitted = re.fullmatch(r"(?:(?:investigate|review|explain|open) )?(?:candidate )?("+BATCH_CID+")",q)
    if submitted:
        return report_batch(submitted[1],"",owner)
    submitted = re.fullmatch(r"(?:generate (?:a )?)?report (?:for )?(?:candidate )?("+BATCH_CID+")",q)
    if submitted:
        return report_batch(submitted[1],"report",owner)
    m = re.fullmatch(r"(?:(?:investigate|review|explain) )?(?:candidate )?("+CID+")",q)
    if m:
        return report(m[1])
    m = re.fullmatch(r"(?:investigate|review|explain|open) (?:the )?(?:rank |result |candidate )?#?(first|second|third|\d{1,3})(?: event| candidate| result| alert)?",q)
    if m:
        rank = {"first":1,"second":2,"third":3}.get(m[1]) or int(m[1])
        if not 1 <= rank <= len(ranking):
            return issue("List recent alerts or ML candidates and select a displayed rank.")
        target = ranking[rank-1]
        if (q.endswith("alert") and not target.isdigit()) or (q.endswith(("candidate","event")) and target.isdigit()):
            return issue("That rank belongs to a different source. Specify the alert or candidate ID.")
        if re.fullmatch(BATCH_CID,target):
            return dict(report_batch(target,"",owner),ranking=ranking)
        return dict(report(target),ranking=ranking)
    explicit = re.fullmatch(r"(?:generate (?:a )?)?report (?:for )?(?:network )?alert #?([1-9]\d{0,9})", q)
    if explicit:
        return report(explicit[1],"report")
    explicit = re.fullmatch(r"(?:generate (?:a )?)?report (?:for )?(?:candidate )?("+CID+")", q)
    if explicit:
        return report(explicit[1],"report")
    if q in REPORT_QUERIES or q in ("why was this flagged","why was this alert generated","why was it flagged","why was this event flagged",
             "supporting evidence","evidence","the evidence","what historical features were observed","historical features",
             "is this an attack","is this confirmed malicious activity","is this malicious","generate a report",
             "generate an investigation report","investigate it","explain this"):
        if len(ids)!=1:
            return issue("Select one item first. Try Investigate alert 17 or Investigate the first event after an ML ranking.")
        if ids[0].isdigit() and "historical features" in q:
            return issue("Historical authentication features are only available for LANL candidates.")
        return dict(report(ids[0],q,old.get("saved_report")),ranking=ranking)
    if q in ("compare models","compare the models","compare the three models","compare all models","compare ml models"):
        results = [ranked(name,1,False) for name in MODELS]
        if any(r.get("retrieval_status") != "success" for r in results):
            return issue("Model comparison unavailable. Retry after all models are available.")
        comparison = [{"model":r["replay"]["model"], "events_scored":r["replay"]["events_scored"],
                       "events_flagged":r["replay"]["events_flagged"]} for r in results]
        lines = [f"{r['model']} · {r['events_scored']} scored · {r['events_flagged']} flagged ({100*r['events_flagged']/r['events_scored']:.2f}%)" for r in comparison]
        return answer("LANL model comparison", "\n".join(lines)
                      +"\nFlag counts describe review volume. They do not measure accuracy.", comparison=comparison)
    m = re.fullmatch(r"(?:top (\d{1,3}) )?(?:(flagged) )?(?:high[- ]risk )?(?:"+MODEL+r" )?(?:ml |authentication )?(?:candidates|authentication events|events|ml results)(?: (flagged by|by|using|from|for) "+MODEL+r")?",q)
    if m and (m[3] or m[5] or any(word in q for word in ("authentication","candidates","ml ","high-risk","high risk"))):
        if m[3] and m[5]:
            return issue("Choose one model per ranking.")
        name = (m[3] or m[5] or "xgboost").replace(" ","_")
        return ranked({"xgb":"xgboost","lr":"logistic_regression","rf":"random_forest"}.get(name,name),
                      int(m[1] or 10),bool(m[2] or m[4]=="flagged by"))
    m = re.fullmatch(r"(?:my )?(?:latest |recent )?(?:live )?(established )?(?:network activity|network traffic|traffic|socket observations|(?:network )?connections|observations|live network)(?: (?:involving |on )?port (\d{1,5}))?(?: (?:in |from |for )?(?:the )?last (five|5|10|15|30|60) (?:min|mins|minutes))?",q)
    top = q in ("which remote ip has the most observations","top remote ips","most active remote ips")
    if m or top:
        return sockets(5 if top or m[3] in (None,"five") else int(m[3]),bool(m and m[1]),
                       int(m[2]) if m and m[2] else None,top)
    if re.search(r"\b(?:alerts?|lanl|xgb|xgboost|ml|random forest|logistic regression|candidates?|monitoring|live|sockets?|network activity|network traffic)\b",q):
        return issue("Try Show recent alerts, Show live connections, or Show top 10 XGBoost candidates. Use Live monitoring to control capture.")
    return None


def retain_report_context(query, result, restored):
    """Keep the active report across non-selecting turns only."""
    state = restored.get("workspace", {})
    if not state.get("report_message") or not state.get("saved_report") or len(state.get("targets", [])) != 1:
        return False
    if result.get("source") == "Live monitoring" and result.get("retrieval_status") == "success":
        return True
    # An unsupported legacy query or simple greeting is not a new selection.
    # Explicitly attempted new investigations must never revive the old report.
    q = clean(query).lower().strip(" .!?")
    if re.search(r"\b(?:investigate|review|alert|candidate|rank|xgboost|lanl|random forest|logistic regression|vpn|ssh|malware|network|socket|traffic|connection|authentication|brute force)\b|\d", q):
        return False
    if result.get("summary","").lower().startswith("unsupported or ambiguous security query"):
        return result.get("retrieval_status") != "success"
    return q in ("hi", "hii", "hello", "hey", "thanks", "thank you", "ok", "okay") and result.get("intent") == "greeting"


def context_for(result, message_id):
    if result.get("retrieval_status") != "success":
        return {}
    state = {"targets":result["targets"],"ranking":result.get("ranking",result["targets"])}
    if result.get("investigation"):
        state["report_message"] = message_id
    return {"workspace":state}


def restore(cursor, previous, owner, conversation_id):
    state = previous.get("workspace") or {}
    if not state.get("report_message"):
        return previous
    cursor.execute("""SELECT m.result FROM conversation_messages m
                      JOIN conversations c ON m.conversation_id=c.id
                      WHERE c.user_id=%s AND c.id=%s AND m.id=%s AND m.role='assistant'""",
                   (owner,conversation_id,state["report_message"]))
    row=cursor.fetchone()
    if not row or not (row[0] or {}).get("investigation"):
        return {}
    return {"workspace":dict(state,saved_report=row[0]["investigation"])}


def dispatch(query, previous, owner=None):
    try:
        return route(query,previous,owner=owner)
    except Exception as exc:
        if getattr(exc,"status_code",None)==404:
            return issue("The requested alert or candidate was not found.")
        import logging
        logging.getLogger(__name__).warning("Workspace retrieval failed (%s)", type(exc).__name__)
        return issue("Workspace retrieval failed. Check the data source and retry. No conclusion is available.")
