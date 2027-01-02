import { useState } from "react";
import api from "../api";

const button = "rounded border border-cyber-green/50 px-3 py-2 text-cyber-green disabled:opacity-40 hover:bg-cyber-green/10";
const fields = {source_user:"demo-user", destination_user:"demo-user", source_computer:"DEMO-A", destination_computer:"DEMO-B", authentication_type:"NTLM", logon_type:"Network", orientation:"LogOn"};
const demo = {
  dataset:"synthetic-functional-demo", time_basis:"dataset_relative_seconds",
  events:[
    {event_id:"warmup-1",timestamp:0,...fields,result:"Fail"},
    {event_id:"warmup-2",timestamp:3300,...fields,result:"Failure"},
    {event_id:"candidate-1",timestamp:3600,...fields,result:"Success"},
    {event_id:"candidate-2",timestamp:3600,...fields,result:"Success",destination_computer:"DEMO-C"},
    {event_id:"candidate-3",timestamp:3900,...fields,result:"Success"},
  ],
};
function saveResult(result) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:"application/json"}));
  const a=document.createElement("a");
  a.href=url; a.download="ThreatCopilot-batch-"+result.batch_sha256.slice(0,12)+".json";
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function validateResult(data, payload) {
  if (data.mode!=="submitted_authentication_batch" || data.feature_contract!=="lanl-strict-prior-v1" ||
      data.independent_evaluation!==false || !/^[a-f0-9]{64}$/.test(data.batch_sha256) ||
      data.model!==payload.model || data.events_received!==payload.events.length ||
      !Array.isArray(data.candidates) || data.candidates.length!==data.events_scored ||
      data.events_scored+data.skipped_warmup+data.skipped_profile!==data.events_received ||
      data.events_flagged!==data.candidates.filter(x=>x.assessment?.flagged===true).length ||
      data.candidates.some((x,i)=>!Number.isFinite(x.assessment?.risk_score) ||
        x.assessment.risk_score<0 || x.assessment.risk_score>1 || x.assessment.model!==payload.model ||
        x.assessment.flagged!==(x.assessment.risk_score>=x.assessment.decision_threshold) ||
        (i>0 && x.assessment.risk_score>data.candidates[i-1].assessment.risk_score))) {
    throw new Error("Unexpected batch response");
  }
  return data;
}
export default function AuthenticationBatch({openChat}) {
  const [source,setSource]=useState("");
  const [model,setModel]=useState("xgboost");
  const [result,setResult]=useState(null);
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const [picked,setPicked]=useState(null);
  function clear() {setResult(null);setPicked(null);setError("");}
  async function run() {
    if(busy) return;
    clear();setBusy(true);
    try {
      if(source.length>1500000) throw new Error("Input exceeds the interface size limit");
      const parsed=JSON.parse(source);
      if(!parsed || Array.isArray(parsed) || typeof parsed!=="object" || !Array.isArray(parsed.events) ||
         parsed.events.length<1 || parsed.events.length>2000) throw new Error("Supply a JSON object with 1–2000 events");
      const payload={...parsed,model};
      const {data}=await api.post("/ml/score-batch",payload);
      setResult(validateResult(data,payload));
    } catch(e) {
      setError(e.response?.status===422 ? "Invalid batch: check fields, unique IDs, timestamp order, and size." :
        e.response?.status===503 ? "Model unavailable. Check the local artifacts." :
        e.response ? "Batch request failed. Check the API and session." : "Could not parse or validate the batch.");
    } finally {setBusy(false);}
  }
  async function saveAndOpen(candidate) {
    if (busy || !result || !openChat) return;
    setError("");setBusy(true);
    try {
      const payload={...JSON.parse(source),model};
      const {data}=await api.post("/ml/save-batch-candidate",{
        batch:payload,candidate_id:candidate.candidate_id,
        expected_model_version:candidate.assessment.model_version,
      });
      if(data.candidate_id!==candidate.candidate_id || !/^[a-f0-9]{64}$/.test(data.evidence_package_hash)) {
        throw new Error("Saved evidence response mismatch");
      }
      openChat("Investigate "+data.candidate_id);
    } catch(e) {
      setError(e.response?.status===409 ? "Candidate changed. Score the batch again." :
        "Could not save private evidence. Check the session, migration and backend.");
    } finally {setBusy(false);}
  }
  return <section className="rounded border border-cyber-green/20 p-4 bg-black/30 space-y-3">
    <h2 className="text-lg text-cyber-green">Score new authentication observations</h2>
    <p className="text-xs text-slate-400">Local, transient batch inference. The first observed hour warms history. Only NTLM / Network / LogOn / Success events are scored. No data is sent to an LLM.</p>
    <fieldset disabled={busy} className="space-y-3">
      <div className="flex flex-wrap gap-3 items-center">
        <button type="button" className={button} onClick={()=>{clear();setSource(JSON.stringify(demo,null,2));}}>Load synthetic demo</button>
        <label>Model <select className="bg-black border border-slate-600 rounded p-2" value={model} onChange={e=>{clear();setModel(e.target.value);}}>
          <option value="xgboost">XGBoost</option><option value="random_forest">Random forest</option><option value="logistic_regression">Logistic regression</option>
        </select></label>
        <button type="button" className={button} disabled={!source.trim()} onClick={run}>Score batch</button>
      </div>
      <label className="block">Authentication JSON (up to 2,000 chronological observations)
        <textarea className="block w-full min-h-32 bg-black border border-slate-600 rounded p-3 text-xs" value={source} maxLength={1500000}
          onChange={e=>{clear();setSource(e.target.value);}} placeholder="Load the synthetic demo to see the input format."/>
      </label>
    </fieldset>
    {busy && <p role="status">Scoring submitted observations…</p>}
    {error && <p role="alert" className="text-amber-300">{error}</p>}
    {result && <div className="space-y-3">
      <p>Received {result.events_received} · Warm-up {result.skipped_warmup} · Other profiles {result.skipped_profile} · Scored {result.events_scored} · Flagged {result.events_flagged}</p>
      <p className="break-all text-xs text-slate-400">Batch SHA-256: {result.batch_sha256}</p>
      {result.limitations.map(x=><p key={x} className="text-xs text-slate-400">{x}</p>)}
      <button type="button" className={button} onClick={()=>saveResult(result)}>Download batch result JSON</button>
      {!result.candidates.length && <p>No eligible events after the warm-up period.</p>}
      {!!result.candidates.length && <><p>Showing {Math.min(100,result.candidates.length)} of {result.candidates.length} ranked events.</p>
        <div className="overflow-auto max-h-80"><table className="w-full text-left text-xs">
          <thead><tr>{["Rank","Event","Timestamp","Source","Destination","Score","Flag","Details"].map(h=><th key={h} className="p-2">{h}</th>)}</tr></thead>
          <tbody>{result.candidates.slice(0,100).map((x,i)=><tr key={x.candidate_id} className="border-t border-slate-700">
            {[i+1,x.event.event_id,x.event.timestamp,x.event.source_computer,x.event.destination_computer,x.assessment.risk_score.toFixed(4),x.assessment.flagged?"Yes":"No"].map((v,j)=><td key={j} className="p-2">{v}</td>)}
            <td><button type="button" className={button} onClick={()=>setPicked(x)}>View features</button> <button type="button" className={button} disabled={busy||!openChat} onClick={()=>saveAndOpen(x)}>Save evidence &amp; open in chat</button></td>
          </tr>)}</tbody>
        </table></div></>}
      <p className="text-xs text-slate-400">Saving a candidate retains the selected observation and relevant prior observations in your private investigation evidence.</p>
      {picked && <details open><summary>Selected observation, calculated prior features and model version</summary>
        <pre className="whitespace-pre-wrap break-all text-xs">{JSON.stringify(picked,null,2)}</pre>
      </details>}
    </div>}
  </section>;
}
