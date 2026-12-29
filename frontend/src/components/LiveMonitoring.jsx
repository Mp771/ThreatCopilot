import { useEffect, useRef, useState } from "react";
import api from "../api";

const panel = "border border-cyber-green/20 bg-black/30 rounded p-4 space-y-3";
const button = "px-3 py-2 rounded border border-cyber-green/50 text-cyber-green text-sm disabled:opacity-40 disabled:cursor-not-allowed";
const muted = "text-xs text-slate-400";
const value = (v) => v == null ? "Not available" : String(v);
const stamp = (v) => v ? String(v) : "Not available";
const errorText = (error) => error.response?.status
  ? `Request failed (HTTP ${error.response.status}). Check backend availability.`
  : "Request failed or timed out. Check the backend and refresh before retrying.";

function Findings({ title, items }) {
  return (
    <section>
      <h4 className="text-cyber-green text-sm mb-1">{title}</h4>
      {items?.length ? <ul className="space-y-1 text-sm list-disc pl-5">
        {items.map((item, i) => <li key={i}>{typeof item === "string" && item.startsWith("retrieved_event_identifiers") ?
          <details><summary className="cursor-pointer">Source event identifiers</summary><p className="break-all">{item}</p></details> :
          typeof item === "string" ? item : JSON.stringify(item)}</li>)}
      </ul> : <p className={muted}>None returned.</p>}
    </section>
  );
}

export default function LiveMonitoring({openChat}) {
  const lock = useRef(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [capture, setCapture] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const [connections, setConnections] = useState(null);
  const [alerts, setAlerts] = useState(null);
  const [selected, setSelected] = useState(null);
  const [report, setReport] = useState(null);
  const [refreshed, setRefreshed] = useState(null);
  const [monitoring, setMonitoring] = useState(null);
  const [pollError, setPollError] = useState("");
  const [pollBusy, setPollBusy] = useState(false);
  const monitoringActive = monitoring?.state === "running" || monitoring?.state === "stopping";

  useEffect(() => {
    let cancelled = false;
    let wasActive = false;
    let first = true;
    let signature = null;
    async function poll() {
      if (cancelled || lock.current) return;
      lock.current = true;
      setPollBusy(true);
      try {
        const {data: state} = await api.get("/network/monitoring/status");
        if (cancelled) return;
        const active = state.state !== "stopped";
        setMonitoring(state);
        const nextSignature = JSON.stringify([state.session_started_at, state.cycles_completed,
          state.last_capture?.capture_finished_at, state.last_analysis?.analysis_finished_at,
          state.retention_last_run_at]);
        if (first || active || wasActive || signature !== nextSignature) {
          setCapture(state.last_capture);
          setAnalysis(state.last_analysis);
          const [c, a] = await Promise.all([
            api.get("/network/connections"), api.get("/network/alerts")
          ]);
          if (cancelled) return;
          setConnections(c.data);
          setAlerts(a.data);
          setRefreshed(new Date().toISOString());
        }
        first = false;
        signature = nextSignature;
        wasActive = active;
        setPollError("");
      } catch (e) {
        if (!cancelled) setPollError(errorText(e));
      } finally {
        lock.current = false;
        if (!cancelled) setPollBusy(false);
      }
    }
    poll();
    const timer = setInterval(poll, 10000);
    return () => { cancelled = true; clearInterval(timer); };
  }, []);

  async function refresh() {
    const [c, a] = await Promise.all([
      api.get("/network/connections"), api.get("/network/alerts")
    ]);
    setConnections(c.data);
    setAlerts(a.data);
    setRefreshed(new Date().toISOString());
  }

  async function run(action, alertId = null) {
    if (lock.current) return;
    lock.current = true;
    setBusy(action);
    setError("");
    try {
      if (action === "start-monitoring" || action === "stop-monitoring") {
        const endpoint = action === "start-monitoring" ? "start" : "stop";
        const {data: state} = await api.post("/network/monitoring/" + endpoint);
        setMonitoring(state);
        if (endpoint === "start") {
          setCapture(state.last_capture);
          setAnalysis(state.last_analysis);
        }
        await refresh();
      } else if (action === "capture" || action === "capture-analyze") {
        if (action === "capture-analyze") setAnalysis(null);
        setCapture(null);
        setConnections(null);
        const result = await api.post("/network/capture");
        setCapture(result.data);
        if (action === "capture-analyze") {
          if (result.data.searchable === true && result.data.indexed > 0) {
            const next = await api.post("/network/analyze");
            setAnalysis(next.data);
          } else {
            setError("Analysis skipped: no newly indexed observations were confirmed searchable. Check capture status.");
          }
        }
        await refresh();
      } else if (action === "analyze") {
        setAnalysis(null);
        setAlerts(null);
        const result = await api.post("/network/analyze");
        setAnalysis(result.data);
        await refresh();
      } else if (action === "investigate") {
        setSelected(alertId);
        setReport(null);
        const result = await api.post(`/investigation/network/${alertId}`, {mode:"deterministic"});
        setReport(result.data);
      } else {
        await refresh();
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      lock.current = false;
      setBusy("");
    }
  }

  return (
    <div className="flex-1 min-h-0 overflow-y-auto text-slate-200 space-y-4 pb-6">
      <section className={panel}>
        <h2 className="text-cyber-green text-lg">Live Network Monitoring</h2>
        <p className={muted}>Backend host socket snapshots | live-network index | collection only while monitoring is started.</p>
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className={button}
            disabled={!!busy || pollBusy || !monitoring || monitoring.state === "stopping"}
            onClick={() => run(monitoringActive ? "stop-monitoring" : "start-monitoring")}>
            {monitoring?.state === "stopping" ? "Stopping..." : monitoringActive ? "Stop live monitoring" : "Start live monitoring"}
          </button>
          <span className={monitoringActive ? "text-cyber-green text-sm" : muted}>
            {monitoring ? monitoring.state : "Checking backend status"}
          </span>
          {monitoringActive && <span className={muted}>Cycles: {value(monitoring.cycles_completed)}</span>}
        </div>
        <p className={muted}>Automatic capture and analysis use one new snapshot per cycle, with a {value(monitoring?.interval_seconds)} second pause between completed cycles. Stop prevents new cycles; an in-flight request may finish first.</p>
        {!!monitoring?.last_error && <p role="alert" className="text-amber-300 text-sm">{monitoring.last_error}</p>}
        {pollError && <p role="alert" className="text-amber-300 text-sm">{pollError} Monitoring status may be stale.</p>}
        <p className={muted}>Raw telemetry retention: {monitoring?.retention_enabled ? "365 days (hourly cleanup)" : "Disabled"} | Last cleanup (UTC): {stamp(monitoring?.retention_last_run_at)} | Deleted: {value(monitoring?.retention_deleted)}</p>
        {!!monitoring?.retention_error && <p role="alert" className="text-amber-300 text-sm">{monitoring.retention_error}</p>}
        <p className={muted}>Expired raw records may be unavailable for old investigations. Saved alerts and downloaded reports are retained. Stop monitoring before leaving if collection is no longer needed.</p>
        <details>
          <summary className="cursor-pointer text-cyber-green text-sm">Manual controls</summary>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={button} disabled={!!busy || pollBusy || monitoringActive} onClick={() => run("capture-analyze")}>Capture and analyze now</button>
          <button type="button" className={button} disabled={!!busy || pollBusy || monitoringActive} onClick={() => run("capture")}>Capture now</button>
          <button type="button" className={button} disabled={!!busy || pollBusy || monitoringActive} onClick={() => run("analyze")}>Analyze stored last 5 minutes</button>
          <button type="button" className={button} disabled={!!busy || pollBusy} onClick={() => run("refresh")}>Refresh records and alerts</button>
        </div>
        <p className={muted}>Manual capture collects fresh observations. Analyze reads stored observations; refresh only reloads the tables.</p>
        </details>
        <p className={muted}>Analysis examines up to 500 observations. Identical detection windows, pairs, rule and counts reuse the original alert. No ML score is assigned to socket snapshots.</p>
        {busy && <p role="status" className="text-cyber-green text-sm">Working: {busy}...</p>}
        {error && <p role="alert" className="text-red-300 text-sm">{error} Previously shown data may be stale.</p>}
        <p className={muted}>Last successful record refresh (UTC): {stamp(refreshed)}</p>
      </section>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className={panel}>
          <h3 className="text-cyber-green">Last capture</h3>
          {!capture ? <p className={muted}>No capture result yet.</p> : <>
            <p>Status: {value(capture.status)}</p>
            <p>Observed: {value(capture.observed)} | Indexed: {value(capture.indexed)} | Failed: {value(capture.failed)}</p>
            <p>Search refresh: {capture.searchable === true ? "Succeeded" : capture.searchable === false ? "Failed" : "Not attempted"}</p>
            <p className={muted}>Capture completed (UTC): {stamp(capture.capture_finished_at)}</p>
          </>}
        </section>
        <section className={panel}>
          <h3 className="text-cyber-green">Last analysis</h3>
          {!analysis ? <p className={muted}>No analysis result yet.</p> : <>
            <p className="text-cyan-300 text-xs">Analysis completed (UTC): {stamp(analysis.analysis_finished_at)}</p>
            <p className={muted}>Requested search window (UTC): {stamp(analysis.query_window_start)} to {stamp(analysis.query_window_end)}</p>
            <p>Analyzed: {value(analysis.events_analyzed)} | Matched: {value(analysis.matched_observations)} | Alerts saved: {value(analysis.alerts_found)}</p>
            <p className={muted}>Analyzed observation span (UTC): {stamp(analysis.detection_window_start)} to {stamp(analysis.detection_window_end)}</p>
            {!!analysis.existing_alert_ids?.length && <p>Existing alerts reused: {analysis.existing_alert_ids.join(", ")}</p>}
            {analysis.detection_truncated && <p className="text-amber-300 text-sm">Incomplete or truncated analysis. Counts and alerts cover only returned observations.</p>}
            {analysis.events_analyzed === 0 && <p className={muted}>No observations analyzed in this search window. Capture fresh observations and analyze again. This does not establish that the network is safe.</p>}
            {!!analysis.alerts?.length && <p className={muted}>New alert IDs: {analysis.alerts.map(a => a.id).join(", ")}</p>}
          </>}
        </section>
      </div>
      <section className={panel}>
        <h3 className="text-cyber-green">Latest stored socket observations (up to 50)</h3>
        {!!connections?.length && <p className={muted}>Newest returned observation (UTC): {stamp(connections[0]["@timestamp"])}</p>}
        {connections === null ? <p className={muted}>Refresh or capture to load records.</p> : !connections.length ? <p className={muted}>No stored observations returned.</p> :
          <div className="overflow-x-auto"><table className="w-full text-xs text-left">
            <thead className="text-slate-400"><tr>{["Timestamp (UTC)", "Local IP", "Local port", "Remote IP", "Remote port", "State", "PID"].map(h => <th key={h} className="p-2">{h}</th>)}</tr></thead>
            <tbody>{connections.map((c,i) => <tr key={i} className="border-t border-slate-700">{[stamp(c["@timestamp"]),c.local_ip,c.local_port,c.remote_ip,c.remote_port,c.status,c.pid].map((v,j) => <td key={j} className="p-2 whitespace-nowrap">{value(v)}</td>)}</tr>)}</tbody>
          </table></div>}
        <p className={muted}>This table includes stored observations from earlier captures, not only the last capture.</p>
      </section>
      <section className={panel}>
        <h3 className="text-cyber-green">Stored rule-based alerts (up to 50)</h3>
        {alerts === null ? <p className={muted}>Refresh or analyze to load alerts.</p> : !alerts.length ? <p className={muted}>No stored alerts returned.</p> :
          <div className="overflow-x-auto"><table className="w-full text-xs text-left">
            <thead className="text-slate-400"><tr>{["ID", "Type / severity", "Local / remote", "Observations", "Created (server)", "Action"].map(h => <th key={h} className="p-2">{h}</th>)}</tr></thead>
            <tbody>{alerts.map(a => <tr key={a.id} className="border-t border-slate-700">
              <td className="p-2">{a.id}</td><td className="p-2">{a.alert_type} / {a.severity}</td>
              <td className="p-2">{value(a.source_ip)} / {value(a.destination_ip)}</td>
              <td className="p-2">{value(a.connection_count)}</td><td className="p-2">{stamp(a.created_at)}</td>
              <td className="p-2"><button type="button" disabled={!!busy || pollBusy} className={button} onClick={() => run("investigate", a.id)}>Investigate</button> <button type="button" className={button} disabled={!!busy} onClick={()=>openChat("Investigate alert "+a.id)}>Open in chat</button></td>
            </tr>)}</tbody>
          </table></div>}
        <p className={muted}>An alert is a rule match, not confirmed malicious activity.</p>
      </section>
      {selected !== null && <section className={panel}>
        <h3 className="text-cyber-green">Grounded investigation | Alert #{selected}</h3>
        {!report ? <p className={muted}>No investigation result available.</p> : <>
          <p>Generation: {value(report.generation_status)} | Retrieval: {value(report.evidence_package?.retrieval_status)}</p>
          <p>Claims: {value(report.total_claims)} | Supported: {value(report.supported_claims)} | Contradicted: {value(report.contradicted_claims)} | Insufficient: {value(report.insufficient_claims)} | Invalid: {value(report.invalid_claims)}</p>
          <button className={button} type="button" onClick={()=>{
            const link=document.createElement("a");
            link.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
            link.download="investigation-"+selected+".json";
            link.click();
            setTimeout(()=>URL.revokeObjectURL(link.href),1000);
          }}>Download investigation JSON</button>
          <details><summary className="cursor-pointer">Evidence table</summary>
            <div className="overflow-auto"><table className="text-left text-xs"><thead><tr><th>Fact</th><th>Value</th><th>Source</th></tr></thead>
            <tbody>{report.evidence_package?.evidence_facts?.map(f=><tr key={f.fact_id}>
              <td className="p-2">{f.field}</td><td className="p-2 max-w-md break-all">{JSON.stringify(f.value)}</td><td>{f.evidence_source}</td>
            </tr>)}</tbody></table></div></details>
          <Findings title="Verified observations" items={report.verified_observations} />
          <Findings title="Unconfirmed hypotheses" items={report.unverified_hypotheses} />
          <Findings title="Rejected claims" items={report.rejected_claims} />
          <Findings title="Insufficient-evidence claims" items={report.insufficient_evidence_claims} />
          <Findings title="Evidence limitations" items={report.evidence_limitations} />
          <Findings title="Analyst actions" items={report.recommended_analyst_actions} />
          <p className={muted}>MITRE mapping status: {value(report.mitre_mapping_status)}. Analyst review required.</p>
          <p className="text-xs text-slate-400 break-all">Evidence package hash: {value(report.evidence_package_hash)}</p>
          <details><summary className="cursor-pointer text-cyber-green">Evidence facts and provenance</summary><pre className="text-xs whitespace-pre-wrap break-all mt-2">{JSON.stringify(report.evidence_package,null,2)}</pre></details>
          <details><summary className="cursor-pointer text-cyber-green">Claim verification results</summary><pre className="text-xs whitespace-pre-wrap break-all mt-2">{JSON.stringify(report.claim_verification_results,null,2)}</pre></details>
        </>}
      </section>}
    </div>
  );
}
