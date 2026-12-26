# ThreatCopilot Phase 2 implementation report
26 December 2026 | D:\Threatcopilot | Phase 1 baseline 98

## 1. Executive summary
The grounded path now enforces typed facts, constrained actions, evidence-linked hypotheses and snapshot-aware verification. All 150 offline cases passed. All 41 protected fingerprints matched. This establishes regression behavior only. No live provider, live database writes, dashboard work, schema change, dependency installation, model training, raw record processing, staging, commits or pushes.

## 2. Recovery checkpoint
D:\Threatcopilot\phase2-recovery-20261226 contains status.txt (33 original entries), head.txt (29dacef prefix), source.tar (136 entries), before.csv, after.csv and a local .gitignore. SHA-256 of source.tar is DA4A626B7A84CC9742903DC12E99B475F105CD0932899E2A68A76A5C61961CD1. Archive includes original pending code, docs, tests, frontend and backups. It excludes .env, datasets, models, environments and dependency/cache trees. Fingerprints do not replace dataset backups. Restore by extracting into a separate empty directory and comparing individual paths before copying selected originals. Never extract over the working tree. Keep this local archive private.

## 3. Persistent context
AGENTS.md defines developer rules. docs/project_context.md records architecture and infrastructure. docs/research_constraints.md records the fixed methodology, counts, primary metrics, confounding, ablation, sensitivity and ranking results. docs/implementation_status.md tracks all Phase 1 finding IDs and milestones. docs/evidence_grounded_investigation.md documents version 2 and a proposed snapshot migration, which remains design only.

## 4. File inventory
Created the four context files, this report, backend/tests/test_phase2.py, backend/tests/test_phase2_api.py and the local recovery materials above. Comparing original archive files against current bytes identified these 17 changed paths:
```text
backend/test_gemini.py
backend/tests/test_grounded_llm.py
backend/app/auth/dependencies.py
backend/app/routes/grounded_investigation.py
backend/app/routes/history.py
backend/app/routes/network.py
backend/app/routes/nlp.py
backend/app/schemas/grounded_investigation.py
backend/app/services/authentication_evidence.py
backend/app/services/claim_verifier.py
backend/app/services/detection_engine.py
backend/app/services/grounded_investigator.py
backend/app/services/grounded_llm.py
backend/app/services/history_service.py
backend/app/services/mitre_mapper.py
backend/app/services/network_evidence.py
docs/evidence_grounded_investigation.md
```
Pre-existing changes in main.py and ai_investigator.py were left intact. Existing nlp.py changes formed the base for the ownership update.

## 5-6. Findings and before/after behavior
|Before|After|Evidence|
|---|---|---|
|Nested true equalled 1, false equalled 0, integers equalled nested floats|Recursive container, scalar-type, key, order and finite checks with float absolute tolerance 1e-9|Four reproduced mismatches now contradicted. Nonfinite values invalid|
|Arbitrary recommendations could say T9999 observed 800 times or confirm attacks|Literal action IDs and server text. Hypotheses require unconfirmed uncertainty, approved kind and supported scoped fact links|Malformed prose causes deterministic fallback. Unsupported hypothesis links withheld|
|Generic package serialization leaked matching_method aliases|Modality-specific scalar projection omits metadata, nested values, class filenames and research fields. System instructions separate from untrusted JSON|Nested provenance, prompt-like username and real replay projection tests|
|Empty object passed and missing keys defaulted|Mandatory disposition, claims, hypotheses and actions. Require observations or explicit abstention/insufficiency|Malformed, empty and explicit abstention fixtures|
|Elapsed time checked only on return|SDK HTTP timeout 30000 ms, one total attempt, plus late rejection|Mock inspected options and raised transport timeout|
|Prompt construction escaped fallback and flags diverged|Preparation inside error boundary, USE_GEMINI and separate network guard, fallback reason and effective mode|Disabled, missing-key, prompt error, timeout, malformed and provider exception tests|
|Duplicate retrieval and interchangeable fact IDs|One package per route, investigation-scoped IDs and required identity/hash on re-verification|Single fetch, cross-alert, stale, unknown ID and client fact tests|
|Silent latest-500 cap|Detection reports cap, matched observations and truncation, including uncertain totals|501 matches fixture|
|Failed retrieval synthesized zero counts|Unavailable aggregates omitted, known stored metadata retained. Empty query separately records zero|Empty, failed, missing-window and API tests|
|Event timing lost, invalid port could raise, socket count overstated|Timestamp/index/ID retained, sorted for hash stability. Invalid ports omitted, observations explicitly described|Shuffled events with malformed ports|
|Static labels could imply techniques|No positive mapping until validated behavioral evidence exists|All three legacy names remain Unknown|
|History list/detail could expose other users|Required identity, parameterized owner conditions, 404 outside scope. NLP saves optional owner and prefixes session|Mock SQL and HTTP checks. Shared SOC evidence readable by either signed analyst|
|Conditional support could mask invalid claims|Expose unconditional supported fraction, zero flag, retained count, discarded hypotheses and fallback|One supported, one contradicted and one invalid gives 1/2 conditional and 1/3 unconditional|
|Live call on module import|Manual entry point behind main guard, --live and enabled configuration|AST inspection only. Script never executed|

## 7. Execution flow
LANL precomputed replay and local ML remain separate from network socket snapshots and threshold rules. JWT -> one server-side lookup -> canonical scoped evidence -> deterministic draft or authorized provider -> local schema validation -> independent verifier -> server-rendered observations, constrained actions and referenced uncertain hypotheses -> analyst. No labels supplied to generation. No Gemini calls during validation. Legacy natural-language search remains available.

## 8. Contract and measures
Existing grounded paths retained. GET evidence and POST investigation return schema 2.0 packages. POST /investigation/verify now requires investigation_id, expected_evidence_hash, exactly one selector and claims. Copy scoped IDs verbatim. Changed identity or hash yields 409, missing evidence 404, bad shape 422, unavailable database 503. No client facts accepted. Network query failure returns metadata with retrieval_failed. Personal history now excludes unowned records. JWT requires exp, sub and integer user_id. Refresh legacy tokens lacking these claims.
The draft requires disposition, claims, hypotheses and recommendations. Actions become fixed text plus action_ids. Hypotheses are structured. Responses include evidence_package_hash, generation_status, fallback and model_metadata. N = supported + contradicted + invalid + insufficient. Coverage = (S+C)/N, conditional support = S/(S+C), supported_fraction = S/N. Undefined ratios return zero. zero_claims flags empty drafts. Pre-filter support compares submitted claims to server evidence. Retained observations require separate independent adjudication for post-filter factual accuracy. Never count fallback as a successful provider generation. See evidence_grounded_investigation.md for API examples.

## 9-10. Regression results
Seven pre-fix cases failed as expected, covering four nested equivalences, prose, empty objects and private metadata. Targeted groups subsequently passed 11, 4, 27 and 40 cases with overlapping coverage. The isolated HTTP module passed 16 in 6.03s. Final service regression module passed 36 in 4.39s. The complete suite includes the original 98 plus 52 new cases. No original case removed, skipped or marked expected failure. test_grounded_llm.py now supplies explicit opt-in, context-managed mocks accepting HTTP options, a valid supported fact and structured hypothesis. The missing-key fixture stays empty. Malformed JSON still requires fallback.
Python 3.11.9, compile exit 0. Collection reported 150 tests in 3.82s. Full execution exited 0 with **150 passed, 1 warning in 7.32s**, no failures or skips. StarletteDeprecationWarning concerns httpx with TestClient. No upgrades performed. Approved execution outside the sandbox enabled local TestClient sockets. Tests use real local model artifacts and precomputed replay, synthetic network data, mock provider clients, JWT fixtures and mocked persistence. No end-to-end live service claims.

## 11. Preservation
Compared Path, Hash and Algorithm for 41 before and 41 after, zero differences. Six joblib, eighteen CSV, fourteen JSON, one TXT, two GZ files. Both GZ files were read as opaque compressed bytes for SHA-256 only. No decompression, record scans or experimental recomputation. Manifests remain in the recovery directory.

## 12. Limits
Live provider acceptance of the JSON schema, service latency and transport behavior remain untested. SDK timeouts do not guarantee a hard wall-clock limit for the entire application. The prompt projection intentionally withholds complex aggregates. Review sensitive scalar telemetry before external use. Scope and hashes detect changed retrieval but provide no immutable archive. Truncation is reported at analysis time only. No positive technique mapping engine exists. Anonymous NLP session collisions, legacy ML/network authorization policy, report trust, wildcard CORS, silent capture errors, absent protocol, replay lookup cost, migrations and frontend auth remain open. Legacy anonymous history cannot be attributed retrospectively. No scientific effectiveness conclusion. Full Phase 1 register in implementation_status.md.

## 13. Commands
PowerShell from the repository root. The source edits and test fixture creation used inline Python via the existing interpreter. The following records the checkpoint, verification and test commands. Read-only source inspection used Get-Content, rg, git status and archive byte comparison.
```powershell
$d='phase2-recovery-20261226'
New-Item -ItemType Directory $d -ErrorAction Stop
git status --short | Set-Content "$d/status.txt"
git rev-parse HEAD | Set-Content "$d/head.txt"
tar -cf "$d/source.tar" --exclude=.env --exclude=__pycache__ --exclude=.pytest_cache --exclude=node_modules --exclude=venv --exclude=datasets --exclude=models backend frontend docs README.md .gitignore
tar -tf "$d/source.tar" | Measure-Object
Get-ChildItem backend/datasets,backend/models -File -Recurse | Where-Object Extension -ne '.gz' | Get-FileHash | Export-Csv "$d/before.csv" -NoTypeInformation
Get-ChildItem backend/datasets -Filter *.gz -Recurse | Get-FileHash | Export-Csv phase2-recovery-20261226/before.csv -Append -NoTypeInformation
Set-Location backend
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line tests/test_claim_verifier.py -k "nested or recursive or claim_verifier"
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line tests/test_grounded_investigation.py -k "no_prose or empty_object or grounded_investigation"
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line tests/test_grounded_llm.py tests/test_grounded_investigation.py
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line tests/test_network_evidence.py tests/test_authentication_evidence.py tests/services/test_detection_engine.py
Set-Location D:\Threatcopilot\backend
& ..\.venv\Scripts\python.exe -m pytest tests/test_phase2_api.py -q --tb=line
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line
& ..\.venv\Scripts\python.exe -B -m pytest tests/test_phase2.py -q -p no:cacheprovider --tb=line
Set-Location D:\Threatcopilot\backend
& ..\.venv\Scripts\python.exe --version
& ..\.venv\Scripts\python.exe -m compileall -q app
"compile=$LASTEXITCODE"
& ..\.venv\Scripts\python.exe -m pytest tests --collect-only -q
& ..\.venv\Scripts\python.exe -m pytest tests -q
Set-Location D:\Threatcopilot
$d='phase2-recovery-20261226'
Get-ChildItem backend/datasets,backend/models -File -Recurse | Get-FileHash | Export-Csv "$d/after.csv" -NoTypeInformation
$before=Import-Csv "$d/before.csv"
$after=Import-Csv "$d/after.csv"
$delta=Compare-Object $before $after -Property Path,Hash,Algorithm
"before=$($before.Count) after=$($after.Count) differences=$(@($delta).Count)"
$after | Group-Object { [IO.Path]::GetExtension($_.Path) } | Select-Object Name,Count
$delta
git diff --check
git diff --cached --stat
Get-FileHash phase2-recovery-20261226/source.tar
```

## 14. Phase 3
1. Confirm trusted origins and analyst access policy for legacy routes. Validate real login, ownership and read-only bounded alert retrieval on approved local fixtures. Compare stored window, event provenance, mapping and hash stability.
2. Exercise provider transport and structured response handling in controlled integration only after separate authorization. Start with synthetic inputs. Keep live telemetry disabled. Record actual timeouts, abstentions and fallback separately.
3. Freeze blinded evaluation cases and corruption controls. Independently score raw and retained factual assertions, citation and numerical accuracy, coverage, false acceptance/rejection, uncertainty and latency. Preserve the existing test cohort and model selection.
4. Review snapshot migration design separately, then schedule the dashboard, grounded reports and prototype demo. No changes in these areas during Phase 2.

## 15. Existing React frontend and integration plan
Phase 2 preserved the existing React/Vite app. A byte comparison of all 21 archived frontend files against the workspace found zero differences. Git reported no frontend changes. This compatibility review used source inspection after the Phase 2 backend edits. Browser behavior remains untested. Future backend contract work must inspect current callers first, preserve existing shapes where possible and document migrations before rollout.

### Current callers and compatibility
Paths below are relative to frontend/src. Axios calls currently use a fixed http://127.0.0.1:8000 origin.

|Caller|Contract and impact|Future adjustment|
|---|---|---|
|components/ChatContainer.jsx lines 7, 52-62|POST /nlp?session_id=chat1 sends query and consumes summary, events, optional timeline and first-event mitre_technique. Anonymous search still works. Anonymous records have no personal owner. Threshold responses already use attackers instead of summary.|Send the signed-in user's bearer token for personal history, use per-conversation session IDs and handle the attackers branch. Treat legacy event labels separately from verified mappings.|
|components/HistoryPanel.jsx lines 13-35|GET /history reads history. GET /history/{id} passes detail to ChatContainer for query, summary, events and optional timeline. Neither call currently sends credentials. List already required authentication. **Breaking change**: detail now requires a token too. Both are owner-scoped. Missing or invalid credentials yield 401 and absent or inaccessible details yield 404 instead of a successful error object.|Use POST /auth/login and a shared authenticated Axios client. Show sign-in on 401 and unavailable history on 404. Clear cached personal data on logout. Never infer ownership of older unowned records.|
|components/ChatContainer.jsx lines 145-155|POST /generate-report still accepts events and returns report. It remains a legacy template.|Keep the existing report flow. Add a distinct grounded report action only after server-side snapshot support is available.|

No current React caller of /ml, /network or /investigation was found. Version 2 verification requires the server's investigation_id, expected_evidence_hash, scoped fact IDs and one selector. New clients must handle 409 by refreshing evidence and asking for review before resubmitting. Do not reconstruct facts from chat text. Render structured hypotheses and server-provided action text separately. Network analysis adds truncation metadata. Preserve Unknown and distinguish missing observations from a measured zero.

### Implementation order for a future approved frontend phase
1. Keep main.jsx, App.jsx, App.css, index.css and the existing Tailwind theme, terminal layout and sound toggle. Add dashboard navigation within this app. Keep ChatContainer.jsx mounted or preserve its chat, event and report state across navigation.
2. Centralize the API origin and token handling in the existing Axios stack. Retain anonymous querying. Reuse HistoryPanel.jsx for personal history and ChatInput.jsx, MessageList.jsx and MessageItem.jsx for conversation, typing and message presentation.
3. Add separate authentication replay and network alert views that open a common evidence detail view. Show model limitations, observation counts, citations, verification outcomes, fallback status and analyst actions. Reuse components/timeline.jsx through an adapter for time, event and optional ip and mitre. ChatContainer currently renders its own inline timeline. Preserve that flow and use a neutral heading for unconfirmed activity. Keep LANL seconds separate from UTC.
4. Before release, check chat, threshold queries, typing, sound, timeline, report rendering, authenticated history, user switching and error states. Test stale hashes, empty and failed retrieval, unknown mappings and deterministic fallback. Compare styling at desktop and narrow widths. Run the existing frontend lint and build scripts and verify browser behavior against approved fixtures.
