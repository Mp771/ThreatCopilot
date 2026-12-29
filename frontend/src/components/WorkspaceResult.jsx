const style = "border border-cyan-700 rounded px-2 py-1 text-xs text-cyan-200 disabled:opacity-40";

function investigationText(report, source) {
  const p = report.evidence_package || {};
  const section = (title, entries) => [title, ...(entries?.length ? entries.map(v=>typeof v==="string" ? "- "+v : "- "+JSON.stringify(v)) : ["None returned"]), ""];
  return ["ThreatCopilot investigation report", source, "Investigation ID: "+(report.investigation_id || "Unavailable"),
    "Generation: "+report.generation_status, "Retrieval: "+p.retrieval_status,
    "Evidence package hash: "+(report.evidence_package_hash || "Unavailable"),
    "Evidence window: "+JSON.stringify(p.relevant_time_window || {}),
    "Verification: "+report.supported_claims+"/"+report.total_claims+" supported; contradicted "+report.contradicted_claims+"; insufficient "+report.insufficient_claims+"; invalid "+report.invalid_claims,
    "", ...section("Verified observations", report.verified_observations),
    ...section("Unconfirmed hypotheses",report.unverified_hypotheses),
    ...section("Rejected claims",report.rejected_claims),
    ...section("Insufficient evidence",report.insufficient_evidence_claims),
    ...section("Evidence limitations",report.evidence_limitations),
    ...section("Analyst actions",report.recommended_analyst_actions),
    "MITRE mapping status: "+(report.mitre_mapping_status || "Unavailable"),
    "Analyst review required. This report does not establish malicious intent.",
    "See the matching JSON export for full evidence facts, source references and verification decisions."].join("\n");
}

export default function WorkspaceResult({result, send, busy}) {
  if (result?.intent !== "workspace" || result.retrieval_status !== "success") return null;
  const report = result.investigation;
  const payload = report || result;
  function download(asText=false) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([asText ? investigationText(report,result.source) : JSON.stringify(payload,null,2)], {type:asText?"text/plain;charset=utf-8":"application/json"}));
    a.download = "ThreatCopilot-" + (report?.investigation_id || "workspace") + (asText?".txt":".json");
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href),1000);
  }
  return <section className="border border-cyan-900 rounded p-3 m-2 space-y-2 text-xs break-words">
    <div className="flex flex-wrap gap-2 items-center">
      <strong className="text-cyan-200">{result.source}</strong>
      <button type="button" className={style} onClick={()=>download()}>Download {report ? "investigation" : "result"} JSON</button>
      {send && !report && result.targets?.length > 0 && <button type="button" disabled={busy} className={style}
        onClick={()=>send("Investigate the first result")}>Investigate first result</button>}
      {report && <button type="button" className={style} onClick={()=>download(true)}>Download report TXT</button>}
      {send && report && <button type="button" disabled={busy} className={style}
        onClick={()=>send("Why was this flagged?")}>Why flagged?</button>}
    </div>
    {report && <>
      <p className="text-cyan-200">{report.supported_claims}/{report.total_claims} supported · Contradicted {report.contradicted_claims} · Insufficient {report.insufficient_claims} · Invalid {report.invalid_claims}</p>
      <details><summary className="cursor-pointer text-cyan-200">Verified observations and evidence limitations</summary>
        <ul className="list-disc pl-5 my-2 space-y-1">{(report.verified_observations || []).map((v,i)=><li key={i} className="break-all">{v}</li>)}</ul>
        <h4 className="text-amber-300">Limitations</h4>
        <ul className="list-disc pl-5 my-2 space-y-1">{(report.evidence_limitations || []).map((v,i)=><li key={i}>{v}</li>)}</ul>
        <h4 className="text-cyan-200">Analyst actions</h4>
        <ul className="list-disc pl-5 my-2 space-y-1">{(report.recommended_analyst_actions || []).map((v,i)=><li key={i}>{v}</li>)}</ul>
      </details>
      <details><summary className="cursor-pointer text-cyan-200">Readable evidence table</summary>
        <div className="overflow-auto max-h-72"><table className="text-left w-full text-xs">
          <thead><tr><th className="p-2">Fact</th><th>Value</th><th>Source</th></tr></thead>
          <tbody>{(report.evidence_package?.evidence_facts || []).map(f=><tr key={f.fact_id} className="border-t border-slate-700">
             <td className="p-2">{f.field}</td><td className="max-w-sm break-all p-2">{JSON.stringify(f.value)}</td><td>{f.evidence_source}</td>
          </tr>)}</tbody>
        </table></div>
      </details>
    </>}
    <details><summary className="cursor-pointer">{report ? "Evidence and claim verification" : "Saved query details"}</summary>
      <pre className="whitespace-pre-wrap break-all max-h-72 overflow-auto mt-2">{JSON.stringify(payload,null,2)}</pre>
    </details>
  </section>;
}
