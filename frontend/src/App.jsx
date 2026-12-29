import AuthenticationReplay from "./components/AuthenticationReplay";
import SummaryHistory from "./components/SummaryHistory";
import { useEffect, useState } from "react";

import ChatContainer from "./components/ChatContainer";
import Login from "./components/Login";
import LiveMonitoring from "./components/LiveMonitoring";

import {
  setAccessToken,
  clearAccessToken,
  setUnauthorizedHandler,
} from "./api";

import "./App.css";


function App() {
  const [pendingQuery, setPendingQuery] = useState("");
  function openChat(query) {
    setPendingQuery(query);
    setView("chat");
  }
  const [view, setView] = useState("chat");
  const [soundEnabled, setSoundEnabled] = useState(false);

  const [session, setSession] = useState(null);

  const [sessionNotice, setSessionNotice] = useState("");


  useEffect(() => {
    return setUnauthorizedHandler(() => {
      setSession(null);

      setSessionNotice(
        "Your session has expired. Please sign in again."
      );
    });
  }, []);


  function handleAuthenticated({ username, token }) {
    setPendingQuery("");
    setAccessToken(token);

    setView("chat");
    setSession({ username });

    setSessionNotice("");
  }


  function handleLogout() {
    clearAccessToken();

    setSession(null);

    setSessionNotice("You have been signed out.");
  }


  if (!session) {
    return (
      <Login
        onAuthenticated={handleAuthenticated}
        sessionNotice={sessionNotice}
      />
    );
  }


  return (
    <div className="h-screen flex flex-col bg-cyber-bg bg-grid-pattern noise-overlay scanline-overlay font-mono">

      <header className="flex-shrink-0 flex flex-wrap items-center justify-between gap-3 px-6 py-4 border-b border-cyber-green/20 bg-black/30">

        <div>
          <h1 className="text-lg font-semibold tracking-wider text-cyber-green">
            THREATCOPILOT
          </h1>

          <p className="text-xs text-slate-500 mt-1">
            ANALYST TERMINAL
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4">

          <div className="text-sm text-slate-300">
            {session.username}
          </div>

          <button
            type="button"
            onClick={() => setSoundEnabled((s) => !s)}
            className={`flex items-center gap-2 px-3 py-1.5 rounded text-xs font-medium border transition-all ${
              soundEnabled
                ? "bg-cyber-green/20 border-cyber-green/50 text-cyber-green"
                : "bg-transparent border-slate-500/50 text-slate-500"
            }`}
            title={soundEnabled ? "Sound on" : "Sound off"}
          >
            SOUND {soundEnabled ? "ON" : "OFF"}
          </button>

          <div className="flex items-center gap-2 text-cyber-green/90">

            <span className="w-2 h-2 rounded-full bg-cyber-green" />

            <span className="text-xs font-medium tracking-wider">
              SESSION ACTIVE
            </span>

          </div>

          <button
            type="button"
            onClick={handleLogout}
            className="px-3 py-1.5 text-xs border border-slate-500/50 rounded text-slate-300 hover:border-red-400 hover:text-red-300 transition-colors"
          >
            LOGOUT
          </button>

        </div>

      </header>

      <nav aria-label="Analyst workspace" className="flex flex-wrap gap-2 px-6 py-2 border-b border-cyber-green/20">
        {[["chat", "Investigation terminal"], ["history", "Summary history"], ["live", "Live monitoring"], ["ml", "ML prioritization"]].map(([key, name]) => (
          <button key={key} type="button" aria-pressed={view === key}
            onClick={() => setView(key)}
            className={`px-3 py-2 rounded border text-xs ${view === key ? "border-cyber-green text-cyber-green bg-cyber-green/10" : "border-slate-700 text-slate-300"}`}>
            {name}
          </button>
        ))}
      </nav>
      <main className="flex-1 flex flex-col min-h-0 p-4 md:p-6">
        <div className={view === "chat" ? "flex flex-col flex-1 min-h-0" : "hidden"}>
          <ChatContainer soundEnabled={soundEnabled} pendingQuery={pendingQuery} dismissQuery={()=>setPendingQuery("")} />
        </div>
        <div className={view === "live" ? "flex flex-col flex-1 min-h-0" : "hidden"}>
          <LiveMonitoring openChat={openChat} />
        </div>
        {view === "history" && <SummaryHistory />}
        {view === "ml" && <AuthenticationReplay openChat={openChat} />}
      </main>

    </div>
  );
}


export default App;
