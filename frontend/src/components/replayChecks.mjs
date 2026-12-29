export function checkReplay(d,m,flagged) {
  if (d.mode!=="offline_precomputed_feature_replay" || d.independent_evaluation!==false ||
      d.cohort!=="lanl_primary_tier1_test" || d.model!==m.model || !Array.isArray(d.candidates) ||
      d.returned_candidates!==d.candidates.length || d.events_scored!==434 ||
      d.matching_candidates!==(flagged?d.events_flagged:d.events_scored)) throw Error("Unexpected replay");
  const seen=new Set();
  let previous=Infinity;
  for (const row of d.candidates) {
    const a=row.assessment;
    if (seen.has(row.candidate_id) || row.candidate_id!==m.model+":"+row.event.event_id ||
        a.model!==m.model || a.model_version!==m.model_version || a.decision_threshold!==m.decision_threshold ||
        !Number.isFinite(a.risk_score) || a.risk_score<0 || a.risk_score>1 || a.risk_score>previous ||
        a.flagged!==(a.risk_score>=a.decision_threshold) || (flagged && !a.flagged)) throw Error("Unexpected ranking");
    previous=a.risk_score;
    seen.add(row.candidate_id);
  }
  return d;
}
export function checkReport(d,id) {
  if (d.generation_status!=="deterministic" || d.evidence_package?.candidate_id!==id ||
      d.evidence_package?.evidence_modality!=="authentication" ||
      ![d.verified_observations,d.evidence_limitations,d.recommended_analyst_actions].every(Array.isArray))
    throw Error("Unexpected investigation");
  return d;
}
