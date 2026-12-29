import WorkspaceResult from "./WorkspaceResult";
import { useState } from "react";
import api from "../api";

const btn = "rounded border border-cyber-green/50 text-cyber-green px-3 py-2 disabled:opacity-50";
function download(id, text) {
  const url = URL.createObjectURL(new Blob([text], {type:"text/plain;charset=utf-8"}));
  const a = document.createElement("a");
  a.href = url;
  a.download = "event-summary-" + id + ".txt";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export default function SummaryHistory() {
  const [menu,setMenu] = useState([]);
  const [thread,setThread] = useState(null);
  const [error,setError] = useState("");
  const [busy,setBusy] = useState(false);
  async function load(id) {
    setBusy(true);
    setError("");
    setThread(null);
    try {
      if (id) setThread((await api.get("/conversations/"+id)).data);
      else setMenu((await api.get("/conversations")).data.conversations);
    } catch { setError("Unable to load history. Retry after checking the server."); }
    finally { setBusy(false); }
  }
  return <section className="overflow-y-auto text-slate-200 text-sm space-y-4 pb-6">
    <h2 className="text-lg text-cyber-green">Summary history</h2>
    <button className={btn} disabled={busy} onClick={()=>load()}>Load recent conversations</button>
    <select className="bg-black p-2 max-w-full" disabled={busy} value={thread?.id || ""} onChange={e=>load(e.target.value)}>
      <option value="">Select conversation</option>
      {menu.map(c=><option key={c.id} value={c.id}>#{c.id} {c.title} · {c.updated_at}</option>)}
    </select>
    {busy && <p>Loading…</p>}{error && <p role="alert">{error}</p>}
    {thread && <><h3>{thread.title} · Legacy summaries are not evidence-grounded</h3>
    {thread.messages.filter(m=>m.role==="assistant").map(m=>{
      const i=thread.messages.indexOf(m);
      const r=m.result || {};
      const text=r.saved_event_report;
      return <article key={m.id} className="border border-cyber-green/30 rounded p-4 space-y-3">
        <h4 className="text-cyber-green">{thread.messages[i-1]?.content} · #{m.id}</h4>
        <p className="text-slate-400">{m.created_at}</p>
        <p className="whitespace-pre-wrap">{m.content}</p>
        <WorkspaceResult result={r}/>
        {text ? <details><summary className="cursor-pointer text-cyan-300">View summary · {r.report_origin}</summary>
          <pre className="whitespace-pre-wrap break-words my-3">{text}</pre>
          <button className={btn} onClick={()=>download(m.id,text)}>Download TXT</button></details> :
          r.retrieval_status==="success" && Array.isArray(r.events) && <button disabled={busy} className={btn} onClick={async()=>{
            setBusy(true); setError("");
            try {
              await api.post("/conversations/"+thread.id+"/messages/"+m.id+"/summary");
              await load(thread.id);
            } catch { setError("Could not rebuild this report. Check the saved result type."); }
            finally { setBusy(false); }
          }}>Rebuild from saved events</button>}
        {Array.isArray(r.events) && <details><summary className="cursor-pointer">Saved events ({r.events.length}) and timeline</summary>
        <pre className="whitespace-pre-wrap break-all">{JSON.stringify({events:r.events,timeline:r.timeline},null,2)}</pre></details>}
      </article>;
    })}</>}
  </section>;
}
