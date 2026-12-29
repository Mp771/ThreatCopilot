import { useEffect, useState } from "react";
import api from "../api";

export default function HistoryPanel({ onLoadConversation, onLoadLegacy, selected, refreshKey, disabled }) {
  const [conversations, setConversations] = useState([]);
  const [legacy, setLegacy] = useState([]);
  const [status, setStatus] = useState("loading");

  useEffect(() => {
    let active = true;
    async function load() {
      const responses = await Promise.allSettled([
        api.get("/conversations"), api.get("/history"),
      ]);
      if (!active) return;
      if (responses[0].status === "fulfilled") {
        setConversations(responses[0].value.data.conversations || []);
      }
      if (responses[1].status === "fulfilled") {
        setLegacy(responses[1].value.data.history || []);
      }
      setStatus(responses.some(r => r.status === "rejected") ? "error" : "ready");
    }
    load();
    return () => { active = false; };
  }, [refreshKey]);

  function renderItem(item, type) {
    const current = selected?.type === type && selected?.id === item.id;
    return (
      <button key={type + item.id} type="button" disabled={disabled}
        aria-current={current ? "true" : undefined}
        onClick={() => type === "conversation" ? onLoadConversation(item.id) : onLoadLegacy(item)}
        className={`w-full text-left rounded px-3 py-2 mb-1 border disabled:opacity-50 ${current ? "border-cyber-green/60 bg-cyber-green/10" : "border-transparent hover:bg-slate-800/50"}`}>
        <div className="text-sm text-slate-200 truncate">{type === "conversation" ? item.title : item.query}</div>
        <div className="text-xs text-slate-500 mt-1">{item.updated_at || item.created_at ? new Date(item.updated_at || item.created_at).toLocaleString() : "Timestamp unavailable"}</div>
      </button>
    );
  }

  return (
    <aside className="w-64 shrink-0 bg-black/40 border border-cyber-green/20 rounded-lg p-3 overflow-y-auto min-h-0">
      <h2 className="font-semibold text-cyber-green text-sm mb-3">Conversations</h2>
      {status === "loading" && <p className="text-xs text-slate-400">Loading history...</p>}
      {status === "error" && <p role="status" className="text-xs text-amber-400 mb-2">Some history could not be refreshed.</p>}
      {status === "ready" && !conversations.length && <p className="text-xs text-slate-400">No conversations yet.</p>}
      {conversations.map(item => renderItem(item, "conversation"))}
      <details className="mt-5 border-t border-cyber-green/20 pt-3">
        <summary className="text-xs text-slate-400 cursor-pointer">Legacy investigations ({legacy.length} shown)</summary>
        <p className="text-xs text-slate-500 my-2">Individual saved results; original conversation context unavailable.</p>
        {legacy.map(item => renderItem(item, "legacy"))}
      </details>
    </aside>
  );
}
