import WorkspaceResult from "./WorkspaceResult";
import { useState, useRef } from "react";
import api from "../api";
import MessageList from "./MessageList";
import ChatInput from "./ChatInput";
import HistoryPanel from "./HistoryPanel";

function welcome() {
  return [{ role: "bot", text: "Welcome to ThreatCopilot.\n\nInvestigate security events using natural language.\n\nTry:\n- Show failed VPN logins\n- Show SSH failures on 2026-02-17\n- Show brute force attempts more than 2", timestamp: Date.now() }];
}
function formatEventTime(value) {
  if (!value) return "Unavailable";

  const normalized =
    typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(value)
      ? value + "Z"
      : value;

  const date = new Date(normalized);

  return Number.isNaN(date.getTime())
    ? "Timestamp unavailable"
    : date.toLocaleString(undefined, {
        timeZoneName: "short"
      });
}

function toMessage(message) {
  const result = message.result;
  let text = message.content;
  if (Array.isArray(result?.attackers)) {
    text += "\n\n" + (result.attackers.length
      ? result.attackers.map(bucket => `Source: ${bucket.key} | Failure events: ${bucket.doc_count}`).join("\n")
      : "No qualifying source buckets were returned.");
  }
  return {role: message.role === "assistant" ? "bot" : "user", text, timestamp: message.created_at};
}
function notify() {
  try {
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (!AudioContext) return;
    const context = new AudioContext();
    const oscillator = context.createOscillator();
    const gain = context.createGain();
    oscillator.connect(gain);
    gain.connect(context.destination);
    oscillator.frequency.value = 800;
    gain.gain.setValueAtTime(0.08, context.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.01, context.currentTime + 0.1);
    oscillator.onended = () => { context.close().catch(() => {}); };
    oscillator.start();
    oscillator.stop(context.currentTime + 0.1);
  } catch { /* notification is optional */ }
}

export default function ChatContainer({soundEnabled, pendingQuery, dismissQuery}) {
  const [chat,setChat] = useState(welcome);
  const [selected,setSelected] = useState(null);
  const [title,setTitle] = useState("New investigation");
  const [operation,setOperation] = useState(null);
  const [historyVersion,setHistoryVersion] = useState(0);
  const [result,setResult] = useState(null);
  const [report,setReport] = useState(null);
  const [notice,setNotice] = useState("");
  const lock = useRef(null);
  const busy = operation !== null;
  const legacy = selected?.type === "legacy";
  const events = result?.retrieval_status === "success" && Array.isArray(result.events)
    ? result.events : legacy && Array.isArray(result?.events) ? result.events : null;
  const timeline = Array.isArray(result?.timeline) ? result.timeline : [];

  function begin(name) {
    if (lock.current) return false;
    lock.current = name;
    setOperation(name);
    setNotice("");
    return true;
  }
  function finish() {
    lock.current = null;
    setOperation(null);
  }
  function refresh() {
    setHistoryVersion(v => v + 1);
  }
  function startNewChat() {
    if (lock.current) return;
    setSelected(null);
    setTitle("New investigation");
    setChat(welcome());
    setResult(null);
    setReport(null);
    setNotice("");
  }
  async function sendMessage(text) {
    if (legacy || !begin("search")) return;
    setResult(null);
    setReport(null);
    setChat(previous => [...previous,{role:"user",text,timestamp:Date.now()}]);
    try {
      let id = selected?.id;
      if (!id) {
        const response = await api.post("/conversations",{ title: text.slice(0,100) });
        id = response.data.id;
        setSelected({type:"conversation",id});
        setTitle(response.data.title);
        refresh();
      }
      const response = await api.post(`/conversations/${id}/messages`,{
        query:text,request_id:crypto.randomUUID(),
      });
      const messages = response.data.messages || [];
      if (messages.length !== 2) throw new Error("Unexpected turn response");
      setChat(previous => [...previous.slice(0,-1),...messages.map(toMessage)]);
      setResult(messages[1].result || null);
      if (soundEnabled) notify();
    } catch {
      setChat(previous => [...previous,{
        role:"bot",text:"Request could not be confirmed. Reopen this conversation to check whether the turn was saved.",timestamp:Date.now()
      }]);
    } finally {
      refresh();
      finish();
    }
  }
  async function loadConversation(id) {
    if (!begin("history")) return;
    try {
      const {data} = await api.get(`/conversations/${id}`);
      const messages = data.messages || [];
      setSelected({type:"conversation",id});
      setTitle(data.title);
      setChat(messages.length ? messages.map(toMessage) : welcome());
      const last = [...messages].reverse().find(m => m.role === "assistant");
      setResult(last?.result || null);
      setReport(null);
    } catch {
      setNotice("Unable to restore the conversation.");
    } finally { finish(); }
  }
  async function loadLegacy(item) {
    if (!begin("history")) return;
    try {
      const {data} = await api.get(`/history/${item.id}`);
      const timestamp = data.created_at || item.created_at || null;
      setSelected({type:"legacy",id:item.id});
      setTitle("Legacy investigation");
      setChat([{role:"user",text:data.query,timestamp},{role:"bot",text:data.summary,timestamp}]);
      setResult({events:data.events});
      setReport(null);
      setNotice("Legacy snapshot: original conversation and filter validity cannot be reconstructed. Select New to start a persistent conversation.");
    } catch {
      setNotice("Unable to restore the legacy investigation.");
    } finally { finish(); }
  }
  async function generateReport() {
    if (!Array.isArray(events) || !begin("report")) return;
    setReport(null);
    try {
      const {data} = await api.post("/generate-report",{events});
      if (typeof data.report !== "string") throw new Error("Invalid report response");
      setReport(data.report);
    } catch { setNotice("Event summary generation failed."); }
    finally { finish(); }
  }
  function downloadReport() {
    if (!report) return;
    const url = URL.createObjectURL(new Blob([report],{type:"text/plain"}));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "ThreatCopilot-Event-Summary.txt";
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  }

  return (
    <div className="flex h-[80vh] w-full max-w-[1600px] mx-auto gap-3">
      <HistoryPanel onLoadConversation={loadConversation} onLoadLegacy={loadLegacy}
        selected={selected} refreshKey={historyVersion} disabled={busy}/>
      <section className="flex flex-col flex-1 min-w-0 min-h-0 bg-black/20 rounded-lg border border-cyber-green/20 overflow-hidden">
        <header className="flex justify-between gap-4 items-center px-4 py-3 border-b border-cyber-green/20">
          <div className="min-w-0">
            <h2 className="text-cyber-green truncate">{title}</h2>
            <p className="text-xs text-slate-500">{legacy ? "Saved snapshot" : selected ? "Saved conversation" : "Not yet saved"}</p>
          </div>
          <button type="button" onClick={startNewChat} disabled={busy}
            className="shrink-0 text-xs border border-cyber-green px-3 py-2 rounded disabled:opacity-40">+ New conversation</button>
        </header>
        {pendingQuery && <div className="px-3 py-2 text-xs text-cyan-200 border-b border-cyan-900 flex items-center gap-3 flex-wrap">
          <span>{pendingQuery}</span>
          <button type="button" disabled={busy || legacy} className="underline" onClick={()=>{
            dismissQuery();
            sendMessage(pendingQuery);
          }}>Send to this conversation</button>
          <button type="button" className="underline" onClick={dismissQuery}>Dismiss</button>
          {legacy && <span>Choose New conversation first.</span>}
        </div>}
        <details className="px-4 py-1 text-xs text-slate-300 border-b border-cyber-green/20">
          <summary className="cursor-pointer text-cyan-300">Ask about live observations, alerts or ML candidates</summary>
          <p className="py-1">Read-only queries. Results are saved with this conversation. ML uses offline LANL data.</p>
          <div className="flex gap-2 flex-wrap max-h-24 overflow-auto pb-1">
            {["Monitoring status","Show live connections","Show recent alerts","Show top 10 XGBoost candidates","Compare models","Investigate the first result","Show supporting evidence"].map(q=>
              <button key={q} type="button" className="rounded border border-slate-700 p-1" disabled={busy || legacy} onClick={()=>sendMessage(q)}>{q}</button>)}
          </div>
        </details>
        {notice && <div role="status" className="px-4 py-2 text-xs text-amber-300 border-b border-cyber-green/20">{notice}</div>}
        <div className="flex-1 overflow-y-auto min-h-0 px-2">
          <MessageList messages={chat} isTyping={operation === "search"}/>
          <WorkspaceResult result={result} busy={busy} send={sendMessage}/>
          {events !== null && !legacy && (
            <details className="m-3 p-3 border border-cyber-green/20 rounded">
              <summary className="text-cyber-green text-sm cursor-pointer">Retrieved event records ({events.length})</summary>
              {events.length === 0 ? <p className="text-slate-400 text-xs mt-2">No matching events returned.</p> :
              <div className="overflow-x-auto mt-3"><table className="text-xs w-full text-left">
                <thead className="text-slate-400"><tr><th className="p-2">Local timestamp</th><th>Source IP</th><th>Event</th><th>Protocol</th></tr></thead>
                <tbody>{events.map((event,index) => <tr key={index} className="border-t border-slate-700">
                  <td className="p-2">{formatEventTime(event.timestamp)}</td>
                  <td>{event.source_ip || "—"}</td><td>{event.event || "—"}</td><td>{event.protocol || "—"}</td>
                </tr>)}</tbody>
              </table></div>}
            </details>
          )}
          {timeline.length > 0 && <details className="m-3 p-3 border border-cyber-green/20 rounded">
            <summary className="text-cyber-green text-sm cursor-pointer">Event Timeline</summary>
            {timeline.map((event,index)=><div key={index} className="flex flex-wrap gap-3 text-xs mt-2"><span className="text-slate-400">{formatEventTime(event.time)}</span><span>{event.event}</span><span>{event.ip}</span></div>)}
          </details>}
        </div>
        <div className="flex items-center gap-2 p-2 border-t border-cyber-green/20">
          <div className="flex-1 min-w-0"><ChatInput onSend={sendMessage} disabled={busy || legacy}/></div>
          <button type="button" onClick={result?.investigation ? ()=>sendMessage("Generate a report") : generateReport} disabled={busy || (!result?.investigation && !Array.isArray(events))}
            className="px-3 py-2 border border-cyber-green text-cyber-green rounded text-xs disabled:opacity-40">
            {operation === "report" ? "Generating..." : "Summary"}</button>
        </div>
      </section>
      {report && <aside className="w-80 shrink-0 overflow-y-auto bg-black/40 border border-cyber-green/20 rounded-lg p-3 text-xs">
        <div className="flex justify-between gap-2 mb-3"><h2 className="text-cyber-green">Legacy Event Summary</h2><button type="button" onClick={()=>setReport(null)}>Close</button></div>
        <p className="text-amber-400 mb-3">Not evidence-grounded{legacy ? "; legacy filters unverified" : ""}</p>
        <button type="button" onClick={downloadReport} className="mb-3 px-2 py-1 border border-cyber-green/40 rounded">Download TXT</button>
        <pre className="whitespace-pre-wrap break-words">{report}</pre>
      </aside>}
    </div>
  );
}
