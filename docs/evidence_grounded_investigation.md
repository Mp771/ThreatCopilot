# Evidence-Grounded Investigation

## Purpose

ThreatCopilot can construct server-generated evidence packages and independently verify typed claims against them. Verification establishes consistency with collected evidence; it does not establish the absolute truth of a security incident.

## Evidence schema

The schema is in `app/schemas/grounded_investigation.py`. Facts identify a field, typed value, evidence source, derivation method, temporal scope and source event references. An evidence package also records the modality, retrieval status and method, time basis, relevant bounded window, limitations, provenance and schema version.

Authentication evidence comes from LANL replay candidates. Its timestamps are dataset-relative seconds, not Unix timestamps. Historical feature values are precomputed aggregated observations. Ground-truth labels and red-team reference keys are excluded.

Network evidence comes from PostgreSQL alert rows and a bounded Elasticsearch query using the stored window. Detection-engine counts are kept separate from retrieved socket-record counts. Repeated psutil observations may represent the same connection and are not treated as unique network sessions.

## Claim verification

The verifier is deterministic and does not call Gemini or any external provider. It accepts equality-style typed comparisons (`eq`, `equals`, `equal`, or `==`).

The verifier rejects duplicate claim IDs, invented or unrelated references, unsupported fields or operators, mismatched types, booleans claimed as integers, invalid temporal scopes and unsupported attack-attribution claims. Numerical claims use an explicitly fixed absolute floating-point tolerance of `1e-9`. Integer claims require integer values.

Outcomes are `supported`, `contradicted`, `insufficient_evidence`, or `invalid_claim`. Every outcome includes a reason. Absence of evidence is not proof that no attack occurred.

## Evidence hash

The package hash is SHA-256 of canonical JSON serialization. Keys are sorted, separators are compact, UTF-8 is used, and `evidence_package_hash` is excluded. The same evidence package therefore produces the same hash.

## Version 2 API
All five routes under /investigation require a signed, unexpired bearer token with an integer user_id and subject. Alerts and replay candidates are shared SOC evidence. Personal history is scoped by user_id. Phase 3 permits anonymous local chat greetings only. NLP searches require bearer identity. Older unowned history is excluded from personal results.

GET /authentication/{candidate_id}/evidence or /network/{alert_id}/evidence returns a server package. POST the same path without /evidence with {"mode":"deterministic"} (default) or {"mode":"gemini"}. One lookup produces the response, observations, and top-level evidence_package_hash. The server prefixes each fact identifier with investigation_id. Use IDs exactly as returned. Scan results are sorted by timestamp, index and ID before hashing. EvidenceReference adds timestamp and index for network records where available.

POST /verify requires exactly one selector (candidate_id or alert_id), investigation_id, expected_evidence_hash and claims. Extra fields such as client-supplied facts are forbidden. Unknown identifiers return 404, invalid contracts 422, changed evidence or mismatched investigation 409 and database unavailability 503. On conflict retrieve and review fresh evidence before resubmission. The hash checks consistency, never authorization. It does not authenticate a historical snapshot.

Example using an existing $base API origin, $headers containing the bearer token and $alertId. This example submits one deliberately wrong count without generating provider traffic.

```powershell
$p = Invoke-RestMethod "$base/investigation/network/$alertId/evidence" -Headers $headers
$f = $p.evidence_facts | Where-Object field -eq 'detected_connection_count' | Select-Object -First 1
if ($null -eq $f) { throw 'No stored count' }
$body = @{
    alert_id = [int]$alertId
    investigation_id = $p.investigation_id
    expected_evidence_hash = $p.evidence_package_hash
    claims = @(@{
        claim_id = 'check-count'
        fact_id = $f.fact_id
        field = $f.field
        claimed_value = ([int]$f.value + 1)
        value_type = 'integer'
        operator = 'eq'
        evidence_references = @($f.fact_id)
    })
} | ConvertTo-Json -Depth 6
Invoke-RestMethod "$base/investigation/verify" -Method Post -Headers $headers -ContentType 'application/json' -Body $body
```

A current snapshot produces contradicted. Substituting an invented evidence reference produces invalid_claim. A fact from a different package cannot be resolved by a shared field name. Nested list order, exact dictionary keys and scalar types matter. Reject non-finite numbers at any depth. Floating absolute tolerance is 1e-9.

## Generation and privacy
grounded-investigation-v2 uses temperature zero, SDK response_json_schema and local Pydantic validation. Require disposition, claims, hypotheses and recommendations. Observations require claims. Explicit abstain and insufficient_evidence have no claims or hypotheses. Action identifiers review, correlate, check_window and review_score resolve to fixed server text. Hypotheses require unconfirmed uncertainty, a modality-specific kind and references to supported facts. Unsupported links are discarded and counted. No technique mapping is enabled without a validated behavioral detector.

Provider inputs contain only modality, retrieval status and selected scalar facts (scoped ID, field, value, type). Nested values, provenance, label metadata, file paths from research provenance, source references, free-form limitations and time scope remain local. The model sees telemetry as untrusted JSON separate from the system instruction. Treat scalar telemetry as potentially sensitive. A field allowlist cannot detect arbitrary secrets embedded in ordinary names. No provider use without explicit mode, USE_GEMINI=true and credentials. Network additionally requires GEMINI_ALLOW_LIVE_NETWORK_TELEMETRY=true. The manual provider script requires explicit --live and enabled configuration. Never run during routine tests.

Default transport timeout 30000 ms and one SDK attempt including the initial request. The application also rejects a late response. Transport limits are distinct from a process-wide wall-clock deadline. Prompt failure, provider failure, timeout, disabled access, missing credentials and invalid drafts produce gemini_fallback with deterministic content. model_metadata records requested and effective model for provider requests, generation_mode, generation_outcome, provider_status, provider_latency_ms (elapsed generation path including setup), fallback and fallback_reason. gemini_generated indicates an accepted draft, which can explicitly abstain.

## Network semantics
POST /network/analyze reports matched_observations, detection_limit, observation_unit and detection_truncated. The latest 500 observations drive detection. An incomplete or unknown total is flagged. Alerts store pair-specific times, so later bounded scans can differ. The cap flag is request-level and is not persisted in alerts. Missing bounds or query failures retain known alert metadata and omit retrieved totals. Empty bounded searches report measured zero. None establish incident absence. High Connection Volume remains Unknown.

## Evaluation
For a parsed draft let N be total_claims, S supported_claims, C contradicted_claims, I invalid_claims and U insufficient_claims. N = S+C+I+U. verification_coverage = (S+C)/N. conditional_evidence_support_rate and legacy evidence_support_rate = S/(S+C). supported_fraction = S/N. Undefined ratios return zero with zero_claims identifying N=0. Keep zero-denominator cases separate in analysis. post_verification_claims counts retained observations. Discarded hypotheses are outside N.
Pre-filter metrics measure consistency of submitted structured claims with available facts. For post-filter accuracy independently adjudicate retained observations, including upstream evidence quality. Self-consistency does not estimate true accuracy. Stratify direct deterministic runs, provider drafts, abstentions, rejected generations and fallback. Never credit fallback claims to Gemini. See phase2_implementation_report.md for regression evidence.

## Proposed migration (design only)
An append-only grounded_evidence_snapshots table could store investigation ID, schema version, canonical hash, evidence JSON, capture time, actor and access scope. A separate run record could reference that snapshot, generator version, outcomes and review annotations. Specify encryption, retention, scope checks and deletion policy before introducing persistent telemetry. No migration was applied.

## Phase 3 integration observations
All /ml and /network operations, /search, /top-attackers and /generate-report now require the same bearer identity as grounded routes. The /nlp handler blocks unauthenticated investigation queries before parser, provider and history access. Use /auth/login for a token and keep personal history user-scoped. Registration accepts 1-72 UTF-8 bytes for bcrypt. Legacy single log events retain Unknown attribution. The current frontend lacks credential management. See phase3_integration_report.md for compatibility and smoke checks.
Four deterministic authentication investigations each supported 23 of 23 claims. Altered counts, fake references and stale hashes yielded contradicted, invalid_claim and 409. Alert 8 had 12 socket records and zero count difference. Six alerts lacked windows and supplied stored metadata only. No provider call or effectiveness experiment was performed. Keep live generation disabled for tests. The Phase 4 protocol is in investigation_evaluation_protocol.md.
