import { useState } from "react";
import api from "../api";
import AuthenticationBatch from "./AuthenticationBatch";
import { checkReplay, checkReport } from "./replayChecks.mjs";

const btn = "rounded border border-cyber-green/50 px-3 py-2 text-cyber-green disabled:opacity-40 hover:bg-cyber-green/10";
const panel = "rounded border border-cyber-green/20 p-4 bg-black/30 space-y-3";
const select = "bg-black border border-slate-600 rounded p-2";
const labels = {logistic_regression:"Logistic regression", random_forest:"Random forest", xgboost:"XGBoost"};

function exportReport(candidate,report) {
  const url=URL.createObjectURL(new Blob([JSON.stringify({candidate,report},null,2)],{type:"application/json"}));
  const link=document.createElement("a");
  link.href=url;
  link.download="lanl-"+candidate.candidate_id.replace(/[^A-Za-z0-9_-]/g,"_")+".json";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

export default function AuthenticationReplay({openChat}) {
  const [models,setModels]=useState(null);
  const [model,setModel]=useState("");
  const [limit,setLimit]=useState(25);
  const [flagged,setFlagged]=useState(false);
  const [result,setResult]=useState(null);
  const [picked,setPicked]=useState(null);
  const [report,setReport]=useState(null);
  const [busy,setBusy]=useState("");
  const [error,setError]=useState("");
  const entry=models?.find(m=>m.model===model);
  function clear() { setResult(null); setPicked(null); setReport(null); setError(""); }
  async function run(task,row) {
    if (busy) return;
    setBusy(task);
    setError("");
    try {
      if (task==="Investigating") {
        setPicked(row); setReport(null);
        const {data}=await api.post("/investigation/authentication/"+encodeURIComponent(row.candidate_id),{mode:"deterministic"});
        setReport(checkReport(data,row.candidate_id));
      } else if (task==="Loading models") {
        clear(); setModels(null); setModel("");
        const {data}=await api.get("/ml/models");
        const available=data.models.filter(x=>x.available);
        setModels(data.models);
        setModel((available.find(x=>x.model===data.default_model)||available[0])?.model||"");
        if (!available.length) setError("No frozen models available. Check the local model directory.");
      } else {
        clear();
        const {data}=await api.get("/ml/replay",{params:{model,limit,flagged_only:flagged}});
        setResult(checkReplay(data,entry,flagged));
      }
    } catch(e) {
      setError(e.response?.status===503 ? "Replay or evidence resources unavailable. Check local model and dataset files." :
        "Could not validate "+task.toLowerCase()+" response. Check API availability and model version.");
    } finally { setBusy(""); }
  }
  return <div className="flex-1 min-h-0 overflow-y-auto space-y-4 text-sm text-slate-200 pb-6">
    <section className={panel}>
      <h2 className="text-lg text-cyber-green">Authentication prioritization</h2>
      <p>LANL 2015 · Offline test cohort replay · Preliminary, uncalibrated scores</p>
      <p className="text-xs text-slate-400">Higher scores rank first for review. A flag is a threshold decision. Replay reuses the evaluation cohort and provides no independent validation.</p>
      <fieldset disabled={!!busy} className="flex flex-wrap items-center gap-3">
        <button className={btn} onClick={()=>run("Loading models")}>Load models</button>
        {models && <>
          <label>Model <select className={select} value={model} onChange={e=>{clear();setModel(e.target.value);}}>
            {!model && <option value="">Unavailable</option>}
            {models.map(m=><option key={m.model} value={m.model} disabled={!m.available}>{labels[m.model]||m.model}{m.available?"":" (unavailable)"}</option>)}
          </select></label>
          <label>Show <select className={select} value={limit} onChange={e=>{clear();setLimit(Number(e.target.value));}}>
            {[10,25,50,100,434].map(n=><option key={n} value={n}>{n}</option>)}
          </select></label>
          <label><input type="checkbox" checked={flagged} onChange={e=>{clear();setFlagged(e.target.checked);}}/> Flagged only</label>
          <button disabled={!model} className={btn} onClick={()=>run("Scoring")}>Run replay</button>
        </>}
      </fieldset>
      {entry && <details><summary className="cursor-pointer">Threshold {entry.decision_threshold} · Model version and features</summary>
        <p className="break-all">{entry.model_version}</p><p>{entry.feature_columns?.join(", ")}</p></details>}
      {busy && <p role="status">{busy}…</p>}
      {error && <p role="alert" className="text-amber-300">{error}</p>}
    </section>
    <AuthenticationBatch openChat={openChat} />
    {picked && <section className={panel}>
      <h3 className="text-cyber-green">{picked.candidate_id} · Score {picked.assessment.risk_score.toFixed(4)}</h3>
      <details><summary className="cursor-pointer">Authentication event and prior features</summary><pre className="whitespace-pre-wrap break-all">{JSON.stringify(picked.event,null,2)}</pre></details>
      {report && <>
        <p>{report.generation_status} · {report.evidence_package.retrieval_status} · {report.supported_claims} of {report.total_claims} claims supported</p>
        <p>Contradicted {report.contradicted_claims} · Insufficient {report.insufficient_claims} · Invalid {report.invalid_claims}</p>
        <h4 className="text-cyan-300">Verified observations</h4>
        {report.verified_observations.length===0 && <p>No verified observations.</p>}
        {report.verified_observations.map((v,i)=><p key={i} className="break-all">{v}</p>)}
        <h4 className="text-cyan-300">Limitations and analyst actions</h4>
        {[...report.evidence_limitations,...report.recommended_analyst_actions].map((v,i)=><p key={i}>{v}</p>)}
        <details><summary className="cursor-pointer">Evidence, unconfirmed hypotheses and verification decisions</summary><pre className="whitespace-pre-wrap break-all">{JSON.stringify(report,null,2)}</pre></details>
        <button className={btn} onClick={()=>exportReport(picked,report)}>Download investigation JSON</button>
      </>}
    </section>}
    {result && <section className={panel}>
      <p>Scored {result.events_scored} · Flagged {result.events_flagged} · Matching {result.matching_candidates} · Shown {result.returned_candidates}</p>
      {!result.candidates.length && <p>No matching candidates.</p>}
      <div className="overflow-auto max-h-96"><table className="w-full text-left text-xs">
        <thead className="sticky top-0 bg-black"><tr>{["Rank","Line","LANL seconds","User","Source","Destination","Score","Flag","Review"].map(h=><th key={h} className="p-2">{h}</th>)}</tr></thead>
        <tbody>{result.candidates.map((r,i)=><tr key={r.candidate_id} className="border-t border-slate-700">
          {[i+1,r.event.line_number,r.event.dataset_timestamp,r.event.source_user,r.event.source_computer,r.event.destination_computer,r.assessment.risk_score.toFixed(4),r.assessment.flagged?"Yes":"No"].map((x,j)=><td key={j} className="p-2">{x}</td>)}
          <td><button className={btn} disabled={!!busy} onClick={()=>run("Investigating",r)}>Investigate</button> <button type="button" className={btn} disabled={!!busy} onClick={()=>openChat("Investigate "+r.candidate_id)}>Open in chat</button></td>
        </tr>)}</tbody>
      </table></div>
    </section>}
  </div>;
}
