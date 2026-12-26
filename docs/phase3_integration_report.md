# ThreatCopilot | Phase 3 integration report
26 December 2026 | MTech thesis | Review 3 scheduled 20-22 January 2027

## A. Executive summary
**Live integration verified** for local infrastructure, bearer authentication, personal history isolation, model inference, replay and deterministic investigations. **Automated test passed** for 166 cases. React builds, but protected UI actions are **blocked** by missing frontend authentication. Gemini stayed offline by explicit user choice. **Scientifically evaluated** applies to none of these Phase 3 checks. Section M is design only.

## B. Phase 2 checkpoint
**Source inspected.** Read AGENTS.md, project_context.md, implementation_status.md, research_constraints.md, phase2_implementation_report.md and evidence_grounded_investigation.md under docs for the latter five. Git status recorded 43 entries (10 tracked modifications and 33 untracked entries, including grouped directories). Existing pending work retained. No staged diff. The Phase 2 recovery directory is inside the repo, locally ignored by its own .gitignore, with no tracked files. Its source.tar matches the reported SHA-256 DA4A626B7A84CC9742903DC12E99B475F105CD0932899E2A68A76A5C61961CD1. All 21 frontend files match that archive.
New ignored checkpoint D:\Threatcopilot\phase3-recovery-20261226 includes head.txt, status.txt, source.tar (143 entries, 124 files, SHA-256 74E47EBD4FEFF59832929AD4FD97C6A5D10D24B67BE157692E92B5CE84AD822D), start.csv and end.csv. Restore selected paths from a separate empty extraction directory after comparing current changes. No .env, dependency tree, model or dataset backup in this archive. No recovery directory relocated or deleted.
**Automated test passed.** Python 3.11.9 root .venv, compile exit 0, 150 passed with one warning in 20.65 seconds before edits. All 41 hashes matched at entry.

## C. Infrastructure
**Live integration verified.** Docker access required narrowly approved Windows execution. threatcopilot-db (postgres:15) up 23 hours, 0.0.0.0:5432 -> 5432/tcp. elasticsearch (docker.elastic.co/elasticsearch/elasticsearch:8.12.0) up 23 hours, 0.0.0.0:9200 -> 9200/tcp and unpublished 9300/tcp. Other postgres:15 containers reverent_montalcini and romantic_bardeen were exited, unneeded and left stopped. No lifecycle changes. These existing database port bindings cover all host interfaces. Firewall reachability was not assessed. Keep on a trusted development host and review bindings separately.
Read-only PostgreSQL 15.16 session confirmed public users, investigations and alerts. Alerts have id and connection_count integer, severity, alert_type, source_ip and destination_ip varchar, description text, created_at timestamp and window_start/window_end timestamptz. Seven alerts, one with both bounds.
Elasticsearch root, health, index listing and mapping HTTP 200. Version 8.12.0. Cluster yellow. soc-logs yellow (5 documents), live-network yellow (1742 documents). No shard repair attempted. @timestamp date, local_ip and remote_ip text with keyword subfields (ignore_above 256), local_port, remote_port and pid long, status text plus keyword. Exact terms on both keyword fields and inclusive date filter independently worked. Protocol absent. Required database, JWT and provider configuration present. No secret values recorded.

## D. Backend startup
**Live integration verified.** Ports 8000 and 5173 initially refused connections. Used root Python Uvicorn bound exclusively to 127.0.0.1:8000. GET /, /docs and /openapi.json each returned 200 before and after changes. Legacy NLP normally enables provider parsing here. Overrode USE_GEMINI and GEMINI_ALLOW_LIVE_NETWORK_TELEMETRY to false in validation processes only, preserving .env. Subsequent runs checked binding before launch and terminated only their own temporary servers. No development server left running by this validation.

## E. Authentication
**Live integration verified.** Initial registration returned 500. An isolated short password reproduced the installed Passlib 1.7.4 and bcrypt 5.0.0 backend initialization exception about 72 bytes before INSERT. Replaced the wrapper with installed bcrypt hashpw/checkpw. Registration now validates 1-72 UTF-8 bytes and avoids silent truncation. Closed duplicate-registration connection on rejection. Automated tests include a standard 2a hash, wrong passwords and multibyte limits. No existing account was used or modified. Older credentials relying on implicit truncation above 72 bytes would require separate recovery.
Two explicitly approved disposable users registered and logged in with HTTP 200. JWT signatures and subject checked in memory. Approximately 3599 seconds remained on each one-hour token. The implementation currently hardcodes one hour. Wrong passwords, missing bearer, malformed bearer and expired signed fixtures all returned 401. Expiration used the real issuer with a backdated test clock for these identities, not a one-hour wait. Authenticated GET /history returned 200. One approved NLP search returned 3 events and saved one history record. Owner list/detail returned 200. Second user's list was empty and detail returned 404. Shared alerts and replay have no user ownership column. Personal records are filtered by user_id. Both accounts and one history row remain pending separately authorized cleanup. Local markers record account names and the row ID for cleanup. No passwords or tokens persisted in the validation materials.

## F. Endpoint authorization matrix
**Source inspected and automated test passed.** Missing required authorization on legacy operational routes was corrected using the existing get_current_user dependency. No RBAC introduced. All signed analysts have the same shared permissions. Public registration is still a deployment risk. No authenticated capture or analysis was invoked.

|Endpoint|Phase 3 policy|Evidence|
|---|---|---|
|GET /, /docs, /openapi.json, /welcome|Intentionally public development surface|First three live 200, welcome source inspected|
|POST /auth/register, /auth/login|Intentionally public enrollment and login|Live 200 and invalid login 401|
|GET /search, /top-attackers|Previously missing authorization, now authenticated shared SOC|Both live 200 with bearer, denial tests|
|POST /nlp|Public local chat only. Investigation, threshold and log operations authenticated before parser and persistence|Greeting live 200. First account search 200 before gate. Anonymous search 401 after. Authenticated ownership regression passed|
|GET /history, /history/{investigation_id}|Authenticated, user-owned|Live owner 200, other user 404|
|POST /generate-report|Previously missing authorization, now authenticated analyst operation on submitted events|Live bearer 200, anonymous 401|
|POST /network/capture, /network/analyze|Previously missing authorization, now authenticated shared SOC writes|Missing and invalid credentials denied in tests. No live mutation|
|GET /network/connections, /network/alerts, /network/investigate/{alert_id}|Previously missing authorization, now authenticated shared SOC|Live 200 and automated denial checks|
|GET /ml/models, /ml/replay and POST /ml/score|Previously missing authorization, now authenticated shared SOC|Live 200, invalid input 422 and denial tests|
|GET /investigation/authentication/{candidate_id}/evidence and POST /investigation/authentication/{candidate_id}|Authenticated shared SOC|Live deterministic 200|
|GET /investigation/network/{alert_id}/evidence and POST /investigation/network/{alert_id}|Authenticated shared SOC|Live deterministic 200|
|POST /investigation/verify|Authenticated shared SOC with scoped facts and expected hash|Live 200 and 409|

Legacy single log event categories formerly mapped failure and malware labels to specific ATT&CK techniques. The log service now retains Unknown without behavioral evidence. The legacy report endpoint still accepts client event fields and is unsuitable for verified evidence exports.

## G. Authentication ML
**Live integration verified.** All registry versions matched primary joblib SHA-256 fingerprints. Nine ordered features matched. Direct score matched the corresponding replay assessment for each model. Missing, extra target, negative and Boolean feature inputs returned 422 for each model. Scores across all returned candidates were bounded [0,1], experimental, uncalibrated and flagged consistently at 0.5. No direct label, confidence, reference key, matching tier/method or target fields found. Replay retains cohort-level context and is a constructed sample. Controls are provisional.

|Model|Scored|Flagged|
|---|---:|---:|
|Logistic Regression|434|231|
|Random Forest|434|214|
|XGBoost|434|205|

## H. Authentication investigations
**Live integration verified.** Chose highest and lowest XGBoost scores per observed source computer with no class lookup. Two hosts, four distinct feature patterns, scores rounded to 0.96769, 0.03133, 0.90710 and 0.00742. For each, GET and POST packages matched, canonical hash and scoped IDs validated, source references, all feature values, dataset-relative timestamps, model version and score matched replay. Each deterministic result had 23 supported observations out of 23, analyst review required, approved actions and no MITRE assignment or hypotheses. Verified valid claim, wrong count and invented reference produced supported, contradicted and invalid_claim respectively, with stale hash HTTP 409 in all four cases. **Automated test passed** for structured unconfirmed hypotheses and rejection of unsupported references. Deterministic output did not exercise nonempty provider hypotheses. No generative quality inference.

## I. Network integration
**Live integration verified.** GET connections returned 50 records, alerts returned 7. Legacy and grounded GET/POST investigation endpoints succeeded for all seven. Alert 8 reported 12 observations. An independent Elasticsearch exact-pair search returned 12. Every ID and timestamp matched the references and each record lay within inclusive bounds for the stored pair. Difference zero, ten supported structured facts. High Connection Volume retained Unknown. No evidence establishes unique sessions, attempts or attacks.
Alerts 7 through 2 lacked windows and retained stored counts 16, 18, 12, 18, 12 and 0. Grounded packages omitted retrieval totals. Legacy responses returned a zero placeholder with missing_detection_window, which must not be displayed as measured absence. **Automated test passed** for empty, failed and truncated cases. No live failures induced. Detection cap and truncation flags belong to /network/analyze and cannot be reconstructed from these rows. No fresh capture, insert or alert analysis was needed or authorized.

## J. Offline Gemini plan
**Source inspected.** google-genai 2.33.0. Default gemini-2.5-flash, USE_GEMINI configured true, network permission off. Structured response_json_schema, separate system instruction, scalar allowlist, Pydantic validation, typed verification, 30000 ms transport option, one total SDK attempt and late-response check. Mocked timeout, provider failure, disabled mode, schema failure and deterministic fallback covered. These checks cannot establish live deadline enforcement.
**Approval status: explicitly deferred.** Proposed at most one potentially billable call after new approval. Cost unknown because billing tier and actual token counts are unknown. Use an isolated synthetic package containing only invented user_auth_count_5m=2, user_auth_count_1h=7 and user_failure_count_1h=1 with synthetic scoped references. No real identity, label, model output, live telemetry or credentials in content. Check outbound projection before dispatch. Request structured observations, unconfirmed permitted hypothesis with relevant fact references and approved actions. Record schema validity, missing optional fields, claim outcomes, provider status, monotonic latency, usage_metadata token counts if present, effective mode and fallback reason. Retain valid abstention separately. Do not retry or count fallback as generation success.

## K. Live Gemini
No real request authorized or executed. No live latency, usage, cost, provider success or timeout result exists.

## L. Frontend
**Source inspected.** App.jsx, ChatContainer, ChatInput, MessageList, MessageItem, HistoryPanel, timeline.jsx, styles, Vite config, package.json and Axios callers. No frontend .env found. Fixed API origin and chat1 session. No existing login, token holder or interceptor. No source edits, framework replacement or dashboard. PowerShell blocked npm.ps1 so npm.cmd ran the same installed commands. Node 22.21.1, npm 11.5.2, React 19.2.4, Axios 1.13.5, Vite 7.3.1. Installed dependencies listed without installation. Build passed, 85 modules in 15.35s. Browserslist reported stale data. Generated ignored dist assets only.
**Live integration verified.** Served production dist on 127.0.0.1:5173 with loopback FastAPI. Headless Chrome isolated profile, external resources blocked. ANALYST TERMINAL rendered green rgb(0,255,136), sound toggled on and greeting returned 200. No audible output judgment. The inline timeline heading appeared for an empty greeting timeline. Populated timeline unverified. Separate timeline.jsx is unused. **Blocked:** anonymous history, real search and report POST returned 401. The search UI mislabels this as a connection error, report panel stayed closed. Authenticated browser flows cannot work without login. No tokens injected.
Future work must extend React. Introduce a complete login form for /auth/login, a memory-only session provider and one Axios instance restricted to the configured backend origin. Attach bearer only to trusted calls. On 401 clear token, per-user chat, events and history, and ask for sign-in. Handle 404 details as unavailable. Use a unique conversation ID, fetch history only after login, and clear state on logout. Avoid storing secrets in frontend environment variables, URLs, local storage or logs. Preserve public greetings. Test protected NLP, threshold responses, timeline, reports, account switching, expired login and logout in Chrome before dashboard work.

## M. Scientific evaluation protocol
Design only in [investigation_evaluation_protocol.md](investigation_evaluation_protocol.md). Deterministic consistency control, paired raw and filtered drafts and independently annotated corruptions. No Phase 4 experiments or model changes.

## N. Files and state
Modified backend/app/auth/password.py, backend/app/main.py, backend/app/routes/auth.py, backend/app/routes/nlp.py, backend/app/schemas/auth.py, backend/app/services/elastic_service.py, backend/tests/services/test_network_api.py, backend/tests/test_ml_inference.py, backend/tests/test_phase2_api.py, AGENTS.md, docs/implementation_status.md and docs/evidence_grounded_investigation.md. Created backend/tests/test_phase3.py, docs/investigation_evaluation_protocol.md and this report. Ignored local checkpoint includes manifests, archive, status, helper scripts and test record markers. Existing research and frontend files preserved. No Git staging or commits.

## O. Regression results
**Automated test passed.** Two password cases and 57 targeted tests passed in overlapping runs. Final compile exit 0, 166 collected in 3.84s, 166 passed in 10.88s, 0 failures or skips, one Starlette TestClient httpx deprecation. All 150 baseline cases retained. ML and network TestClient fixtures now supply signed test credentials. The previous anonymous NLP ownership case now requires 401 and no persistence instead of successful anonymous storage. Authenticated ownership remains checked. Sixteen additions cover bcrypt, twelve legacy denial paths, public chat and conservative MITRE attribution. Live checks in D-I and L are separate.

## P. Preservation
Phase 2 after.csv compared with both start.csv and end.csv by algorithm, path and SHA-256. Each comparison 41 vs 41, zero differences. Hashing read opaque compressed bytes only. No archive parsing, rescan, retraining or result regeneration. All 21 frontend files byte-identical to both checkpoints.

## Q. Remaining blockers
No provider approval. Missing frontend identity flow, uncontrolled enrollment for a shared SOC deployment, legacy report trust, CORS policy and database bindings require review. Elasticsearch yellow requires separate diagnosis. One bounded alert limits generalization. Live empty, failure and truncation conditions untested. Durable snapshot persistence remains design only. Cleanup of two accounts and one history entry awaits explicit permission. The earlier approvals are exhausted.

## R. Commands
Principal PowerShell commands below. Source reading used Get-Content, rg and inline Python archive comparison. The infrastructure check used an approved read-only local session. The first Uvicorn run was interrupted after the registration failure. serve.py checks the port, launches the same Uvicorn process with provider flags off, runs the named helper and terminates the child. Local helper paths are relative to backend and retained for inspection. Do not repeat account-writing checks without new authorization. The npm.cmd entries show the execution-policy fallback.

```powershell
$d='phase3-recovery-20261226'
New-Item -ItemType Directory $d -ErrorAction Stop | Out-Null
'*' | Set-Content "$d/.gitignore"
git status --short | Set-Content "$d/status.txt"
git rev-parse HEAD | Set-Content "$d/head.txt"
tar -cf "$d/source.tar" --exclude=.env --exclude=.env.* --exclude=__pycache__ --exclude=.pytest_cache --exclude=node_modules --exclude=venv --exclude=datasets --exclude=models --exclude=dist backend frontend docs README.md AGENTS.md .gitignore
tar -tf "$d/source.tar" | Measure-Object
Get-FileHash "$d/source.tar" | Select-Object -ExpandProperty Hash
$d='phase3-recovery-20261226'
Get-ChildItem backend/datasets,backend/models -File -Recurse | Get-FileHash | Export-Csv "$d/start.csv" -NoTypeInformation
$a=Import-Csv phase2-recovery-20261226/after.csv
$b=Import-Csv "$d/start.csv"
$diff=Compare-Object $a $b -Property Path,Hash,Algorithm
"Phase2=$($a.Count) current=$($b.Count) differences=$(@($diff).Count)"
Set-Location D:\Threatcopilot\backend
& ..\.venv\Scripts\python.exe --version
& ..\.venv\Scripts\python.exe -m compileall -q app
"compile=$LASTEXITCODE"
& ..\.venv\Scripts\python.exe -m pytest tests -q
Set-Location D:\Threatcopilot
docker ps -a --format "{{.Names}} {{.Image}} {{.Status}} {{.Ports}}"
Set-Location D:\Threatcopilot\backend
@'
import psycopg2,socket,httpx
from dotenv import dotenv_values
d=dotenv_values('.env')
try:
 assert d['POSTGRES_HOST'] in ('localhost','127.0.0.1','::1')
 c=psycopg2.connect(**{k:d['POSTGRES_'+v] for k,v in zip(('host','port','dbname','user','password'),('HOST','PORT','DB','USER','PASSWORD'))},connect_timeout=4)
 c.set_session(readonly=True)
 q=c.cursor()
 q.execute("select table_name from information_schema.tables where table_schema='public'")
 print('postgres',c.server_version,q.fetchall())
 q.execute("select column_name,data_type from information_schema.columns where table_schema='public' and table_name='alerts'")
 print(q.fetchall())
 q.execute("select count(*),count(window_start),count(window_end) from alerts")
 print('alerts',q.fetchone())
 c.close()
except Exception as e: print('postgres error',type(e).__name__)
with httpx.Client(base_url='http://127.0.0.1:9200',trust_env=False,timeout=10) as client:
 for path in ['/','/_cluster/health','/_cat/indices?format=json&h=index,health,docs.count','/live-network/_mapping']:
  try:
   r=client.get(path); j=r.json(); print(path,r.status_code, j['version']['number'] if path=='/' else j['status'] if 'health' in path and 'cluster' in path else j["live-network"]["mappings"]["properties"] if 'mapping' in path else j)
  except Exception as e:print(path,type(e).__name__)
for port in [8000,5173]:
 with socket.socket() as s:s.settimeout(3);print(port,s.connect_ex(('127.0.0.1',port)))
'@ | & ..\.venv\Scripts\python.exe -B -
Set-Location D:\Threatcopilot\backend
$env:USE_GEMINI='false'
$env:GEMINI_ALLOW_LIVE_NETWORK_TELEMETRY='false'
& ..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
Set-Location D:\Threatcopilot\backend
$env:PYTHONPATH=(Get-Location).Path
& ..\.venv\Scripts\python.exe -B -u ..\phase3-recovery-20261226\authcheck.py
& ..\.venv\Scripts\python.exe -m pytest tests/test_phase3.py -q
Set-Location D:\Threatcopilot\backend
$env:PYTHONPATH=(Get-Location).Path
& ..\.venv\Scripts\python.exe -B -u ..\phase3-recovery-20261226\serve.py ..\phase3-recovery-20261226\authcheck.py
Set-Location D:\Threatcopilot\backend
& ..\.venv\Scripts\python.exe -m pytest tests/test_phase3.py tests/test_phase2_api.py tests/test_ml_inference.py tests/services/test_network_api.py -q --tb=line
Set-Location D:\Threatcopilot\backend
$env:PYTHONPATH=(Get-Location).Path
& ..\.venv\Scripts\python.exe -B -u ..\phase3-recovery-20261226\serve.py ..\phase3-recovery-20261226\live.py
Set-Location D:\Threatcopilot\frontend
node --version
npm.cmd --version
npm.cmd ls --depth=0
npm.cmd run build
Set-Location D:\Threatcopilot\backend
$env:PYTHONPATH=(Get-Location).Path
& ..\.venv\Scripts\python.exe -B -u ..\phase3-recovery-20261226\serve.py ..\phase3-recovery-20261226\ui.py
Set-Location D:\Threatcopilot\backend
& ..\.venv\Scripts\python.exe --version
& ..\.venv\Scripts\python.exe -m compileall -q app
"compile=$LASTEXITCODE"
& ..\.venv\Scripts\python.exe -m pytest tests --collect-only -q
& ..\.venv\Scripts\python.exe -m pytest tests -q
Set-Location D:\Threatcopilot
$d='phase3-recovery-20261226'
Get-ChildItem backend/datasets,backend/models -File -Recurse | Get-FileHash | Export-Csv "$d/end.csv" -NoTypeInformation
$a=Import-Csv phase2-recovery-20261226/after.csv
$b=Import-Csv "$d/end.csv"
$diff=Compare-Object $a $b -Property Path,Hash,Algorithm
"Phase2=$($a.Count) current=$($b.Count) differences=$(@($diff).Count)"
git check-ignore -v phase2-recovery-20261226/source.tar phase3-recovery-20261226/source.tar
git diff --check
git diff --cached --stat
git status --short -- frontend
```

## S. Recommended Phase 4
1. Review annotation rubric, independent source worksheets, power assumptions and synthetic data governance. Freeze approved fixtures and hash manifests.
2. Implement local blinded reference scoring and mutation checks with no external provider access. Separate draft outcomes, post-filter adjudication and fallback.
3. Only after separate approval consider the single synthetic feasibility request in J. Any paired provider evaluation requires its own budget and approval.
4. Plan frontend authentication as a separate compatibility milestone before integrated dashboard work. Keep the existing ML selection and experimental limitations unchanged.
