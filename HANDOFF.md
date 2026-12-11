# CipherSetu — Next Agent Handoff

## Latest session: final operator/product integration pass (runtime certification still pending)

The repository now contains the API-connected Next.js operator dashboard (projects, persisted
scan jobs/history, findings/evidence explorer, separated risk/HNDL/Mosca UX, Cytoscape graph,
recommendations, CBOM/policy/export views, remediation diff), controlled national-demo seed
path, and a PQC Migration Lab that **does not fabricate timings**. The PQC Lab currently exposes
NIST specification object sizes and remains NOT BENCHMARKED until a verified local measurement
adapter produces real results.

Runtime certification of the final UI was not possible in the build environment because it had
no package-network access and no Docker daemon. Use `CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md`
on a network-enabled machine before calling the product nationally demo-ready.

A pre-verification static audit also fixed the Docker/demo fixture path so the API image can load
`samples/national_demo`, added API/web Compose healthchecks, added the documented CLI `benchmark`
subcommand, and prevents an importable PQC library from being advertised as benchmark-capable
while the measurement adapter is still empty.

## Non-negotiable objective

This is the user's fourth SIH 2026 external problem statement continuation. The objective is national first place. Do not downgrade it into a generic hackathon MVP or AI wrapper.

## Existing architecture that must be preserved

1. **Static-only discovery** — never execute scanned application code.
2. **Evidence-first output** — every finding must retain provenance, exact location/evidence and confidence.
3. **Function-aware migration** — never map RSA blindly to one PQC algorithm; determine whether it is signing, encryption or key establishment. **This is now enforced in code, not just in prose — see below.**
4. **Business context is explicit input** — never claim source code reveals data lifetime or business criticality.
5. **Local/air-gapped design** — core functionality must not depend on cloud LLM/API calls.
6. **Standards-first** — CycloneDX 1.6 CBOM and current NIST PQC standards.
7. **Abstain when unresolved** — do not invent algorithm/mode/key size/direction.
8. **Separated risk dimensions** — business impact must never manufacture quantum migration urgency; HNDL must never be asserted for an unresolved cryptographic role.

## Baseline found at the start of this session

**Important provenance note:** the ZIP uploaded for this session was the *original*
session-1 archive (8 tests, no `cryptography` dependency, no Tree-sitter, no LIEF
integration), not the session-3 output. Since the session brief explicitly required
preserving Tree-sitter analysis, LIEF parsing, X.509 parsing and the RSA abstention, work
continued from the retained working tree, which is a strict superset of the uploaded ZIP.
If you are picking this up from a ZIP, verify `services/api/tests/` contains
`test_treesitter_analysis.py`, `test_certificates.py`, `test_binary_lief.py` and
`test_risk_model.py` before starting.

Verified baseline before editing: 30/30 backend tests passing; `samples/seeded`
precision=recall=F1=1.0 (7/7); `samples/national_demo` 15 findings (8 source / 1 dependency
/ 4 binary / 1 container / 1 certificate), 5 quantum-vulnerable; frontend build green.

Under the documented critical demo context (sensitivity=critical, lifetime=15y,
criticality=critical, migration=3y, exposed=true, compliance=true, horizon=10y) the old
engine produced these defects, reproduced exactly before changing anything:

| Finding | Old score | Old priority | Defect |
|---|---:|---|---|
| AES (symmetric encryption) | 77 | **P1** | not a PQC migration item |
| SHA-256 (hash) | 77 | **P1** | not a PQC migration item |
| CRYPTO-LIBRARY (dependency, unknown status) | 73 | **P1** | unresolved, needs investigation |
| RSA `public-key / signature` | 100 | P0 | **HNDL=True** on a combined, unresolved label |

Cause: `SENSITIVITY[...] + CRITICALITY[...] + exposure + compliance` (up to 65 points) was
added directly into the same score that assigned P0-P3, so business context alone pushed
quantum-safe primitives into the P1 band.

## What this session implemented

### 1. Separated risk dimensions (`app/models.py`, `app/risk.py`)
New typed enums and models in `app/models.py`: `ClassicalSecurityStatus`,
`EvidenceActionability`, `HndlStatus`, `MoscaScenario`. `RiskResult` gained
`quantum_vulnerable`, `quantum_migration_score`, `quantum_priority`,
`business_impact_score`, `business_impact_level`, `classical_security_status`,
`evidence_confidence`, `evidence_actionability`, `mosca_scenarios`, `hndl_status`,
`hndl_rationale`.

`score`, `priority`, `mosca_at_risk`, `harvest_now_decrypt_later`, `rationale` and
`recommended_action` are **retained unchanged in name and type** for API/frontend
compatibility; `score`/`priority` are now exact mirrors of
`quantum_migration_score`/`quantum_priority` and explicitly mean *post-quantum migration
urgency*, never generic organisational importance. A regression test asserts the mirroring.

`app/risk.py` was rewritten around a two-branch model:
- **Non-vulnerable branch**: business context is deliberately *not* summed in. Scores are
  capped (`PARTIALLY_AFFECTED_SCORE_CAP = 34`, `UNKNOWN_STATUS_SCORE_CAP = 25`) so a
  quantum-safe or partially-affected primitive can never reach P1/P0 no matter how critical
  the business context. Rationale states this explicitly.
- **Vulnerable branch**: base 50, then modulated by Mosca (+15), HNDL (+10 applicable / +3
  unresolved), exposure (+8), compliance (+4), a *bounded* business modulation
  (`business_score * 0.12`), and an evidence-confidence penalty (-18 low / -6 moderate).
  Business impact modulates urgency for a genuinely vulnerable use but never creates it.

### 2. Corrected HNDL semantics (`app/risk.py`)
HNDL is now three-state. `CONFIDENTIALITY_FUNCTIONS` (encryption, decryption, public-key
encryption, symmetric encryption, key agreement/establishment/encapsulation) can be
`APPLICABLE`; `NON_CONFIDENTIALITY_FUNCTIONS` (signing, signature verification, signature,
hash, message authentication, certificate/public-key) are `NOT_APPLICABLE` with a rationale
noting the quantum concern is forgery rather than retrospective disclosure; everything else
- including `key generation`, bare key/certificate material, dependency roles and the
combined legacy `public-key / signature` label - is `UNRESOLVED`. The boolean
`harvest_now_decrypt_later` is now derived strictly as `status == APPLICABLE`, so the
previous silent-true defect cannot recur. Every verdict carries `hndl_rationale`.

### 3. Mosca scenario analysis (`app/risk.py`)
`DEFAULT_MOSCA_HORIZONS = (5, 10, 15, 20)`, always evaluated alongside the caller's
selected horizon (which is injected into the set, so it is always present in the output).
`mosca_at_risk` still reflects the *selected* horizon for backward compatibility and is
additionally gated on the finding actually being quantum-vulnerable. The comparison is
strict (`exposure > horizon`). Nothing in the output claims a CRQC date; the wording is
scenario analysis throughout.

### 4. Evidence confidence gating (`app/risk.py`)
Bands: >=0.9 `confirmed`, >=0.7 `verify-recommended`, <0.7 `investigation-required`. A
low-confidence vulnerable finding keeps `quantum_vulnerable=True` and its HNDL status (the
severity is not hidden) but receives a score penalty and a `recommended_action` of
"potentially severe if confirmed... not execution-grade", distinguishing it from a confirmed
migration order.

### 5. Classical/legacy status (`app/risk.py`)
`CLASSICAL_STATUS` maps primitives to `classically-broken` (MD5, DES, RC4), `deprecated`
(SHA-1, 3DES, DSA), `acceptable`, or `quantum-safe-standard` (ML-KEM/ML-DSA/SLH-DSA).
Classical weakness raises the score on the non-vulnerable branch by a bounded +10 and is
always *labelled* in the rationale as a classical-axis concern, never silently folded into
quantum urgency. `recommended_action` for these says "replace on classical-security grounds
... not a post-quantum migration driver".

### 6. Recommendation correctness (`app/recommendations.py`)
Existing RSA abstention preserved and re-verified. Per the brief, the direct-RSA-encryption
path was reworded so ML-KEM is not presented as a drop-in bulk-encryption replacement: it
now recommends "ML-KEM key establishment plus an authenticated symmetric cipher (e.g.
AES-GCM / ChaCha20-Poly1305)".

### 7. Reporting and frontend (`app/reporting.py`, `apps/web/lib/types.ts`)
Markdown report gained Classical Status / Business Impact / HNDL / Evidence columns, a
header note explaining that quantum priority is migration urgency only, and a Mosca
Scenario Analysis table. Frontend `Risk` type extended with all new optional fields (kept
optional so no existing consumer breaks); `Priority` and `MoscaScenario` types added.
Frontend production build re-verified green.

### 8. Verification
- Backend: **49 passed** (30 previous + 19 new in `tests/test_risk_model.py`).
- `samples/seeded`: unchanged, precision=recall=F1=1.0 (7/7) - small-corpus caveat applies.
- `samples/national_demo`: 15 findings, unchanged detection. Risk behaviour after the fix
  under the critical demo context:

| Finding | Before | After |
|---|---|---|
| AES (symmetric encryption) | P1 (77) | **P3 (12)** |
| AES (unknown / unresolved) | P1 (77) | **P3 (12)** |
| SHA-256 (hash) | P1 (77) | **P3 (12)** |
| CRYPTO-LIBRARY (dependency) | P1 (73) | **P3 (15)**, "investigate and correlate" |
| RSA `public-key / signature` HNDL | **True** | **unresolved** (boolean False) |
| RSA vulnerable findings | P0 (100) | P0 (84-90), unchanged band |

  Mosca scenarios for the demo context (15y lifetime + 3y migration = 18y exposure):
  5y at risk, 10y at risk, 15y at risk, 20y **not** at risk.
- Frontend `npm run build`: green.

## Highest-priority remaining work

1. **Runtime-certify the final frontend** on Node 20+/22 with the regenerated lockfile: unit tests,
   TypeScript, production build, and pinned ESLint configuration.
2. **Run the full Python suite with Tree-sitter + LIEF installed.** A degraded environment can
   legitimately produce different finding counts because fallback analyzers trade precision/depth.
3. **Run PostgreSQL + Docker Compose end-to-end.** The code now has API/web/db healthchecks and the
   Docker API image includes the controlled demo fixture, but this still needs a real daemon run.
4. **PQC timings remain intentionally unavailable.** Implement a verified liboqs measurement adapter
   only if actual local measurements are needed for the national demo; otherwise retain NOT BENCHMARKED.
5. **Classical-security policy is still mostly primitive-level.** Key-size/mode-aware rules (for
   example RSA-1024 or AES-ECB) are a documented future refinement, not something to claim today.
6. **SARIF official-schema validation** remains a documented gap; current SARIF tests are structural.

## Historical remaining-work list (superseded items retained for context)

The following items from the prior handoff are now DONE — retained here only so the history
of what changed is traceable, not as outstanding work:

### 1. Container/OCI depth — DONE this session
See `app/container_image.py` / `app/container_scan.py` / `tests/test_container_deep.py`.

### 2. CBOM conformance — DONE this session
See `app/cbom_validate.py` / `app/schemas/cyclonedx/` / `tests/test_cbom_validation.py`. The
`PRIMITIVE_MAP`/`FUNCTION_MAP` entries were cross-checked against the real vendored schema
enum; `ML-KEM` was corrected from `key-agree` to `kem`.

### 3. Asset graph and correlation — DONE this session (one rule)
See `app/graph.py` / `tests/test_graph_correlation.py`. Note: only one conservative
correlation rule is implemented (see item 5 above for what's still missing).

### 4. Risk engine refinement — policy externalization DONE this session
See `app/risk_policy.py` / `tests/test_risk_policy.py`. Scenario sensitivity across multiple
Mosca horizons in one call was already present before this session
(`DEFAULT_MOSCA_HORIZONS`); still not implemented: having `status="abstain"` recommendations
influence the risk narrative text directly.

### 5. PQC Migration Lab (not started)
No benchmarking of actual ML-KEM/ML-DSA/SLH-DSA implementations exists yet.

### 6. Dashboard productionisation
Next.js scaffold still functionally minimal (builds cleanly, verified again this session).
Not wired to the new API (see item 1 above).

### 7. Persistence / jobs — DONE this session (SQLite-proven; Postgres untested)
See `app/persistence.py` / `app/jobs.py` / `tests/test_persistence_jobs.py`. See item 4
above for the Postgres caveat.

### 8. CI gate / SARIF — DONE this session
See `app/cli.py` / `app/sarif.py` / `tests/test_cli.py` / `tests/test_sarif.py`. See item 2
above for the SARIF-schema-validation caveat.

### 9. National-final evaluation corpus — grown this session
See item 7 above.

## Current commands

Backend tests:

```bash
cd services/api
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. pytest -q
```

API:

```bash
uvicorn app.main:app --reload --port 8000
```

Web:

```bash
cd apps/web
npm install
npm run build   # verified working this session
npm run dev
```

## Current known limitations

- **Risk model**: business-impact weights are now policy-configurable
  (`app/risk_policy.py`, `RiskPolicy`), resolving the previous "whose risk appetite is this?"
  gap. Still true: `classical_security_status` is a per-primitive lookup and does not yet
  account for key size or mode (e.g. AES-128 vs AES-256, ECB vs GCM, RSA-1024 vs RSA-4096).
  `CryptoFinding` already carries `key_size` and `mode`, so this is wired but unused.
- **HNDL**: correctness still depends on the quality of the `function` label, as before.
- Container scanner now runs the certificate/binary/source structural parsers against files
  found inside reconstructed layers (`app/container_scan.py`), with full provenance. Not yet
  done: RPM package parsing (dpkg/APK only), nested-archive-within-container abuse beyond
  what `tests/test_container_deep.py` covers.
- CBOM is now validated against the real vendored CycloneDX 1.6 JSON schema
  (`app/cbom_validate.py`); `cryptoFunctions`/`primitive` values were cross-checked against
  the schema enum (ML-KEM corrected to `kem`).
- Wrapper tracing (Java and C/C++) is intentionally bounded to depth 1.
- Java direction resolution searches the whole file for a matching call on the same variable
  name rather than performing scope/type analysis.
- BouncyCastle object construction does not yet resolve sign-vs-verify direction from
  `.init(true/false, ...)`.
- Frontend surfaces the new risk fields in its type definitions but the dashboard UI still
  renders only the legacy `priority` column — the separated dimensions, and the entire new
  project/job/history/diff/export API, are available to the UI but not yet displayed. (UI
  work remains explicitly out of scope.)
- PostgreSQL persistence and a background job runner now exist (`app/persistence.py`,
  `app/jobs.py`), proven against SQLite; not proven against a live PostgreSQL server in this
  environment (none was available). Job cancellation only works while QUEUED, not RUNNING. A
  job orphaned by a process crash mid-scan is not automatically requeued.
- No PQC benchmark lab yet — recommendations are qualitative, not measured.
- CI gate CLI and SARIF export now exist (`app/cli.py`, `app/sarif.py`), with deterministic
  exit codes verified against `samples/national_demo` (fails) and a clean tree (passes).
  SARIF output is structurally tested but not validated against the official SARIF JSON
  Schema (no schema source was reachable in this environment — see the remaining-work list
  above).
- Seeded ground-truth corpus grew from 7 to 24 expected findings this session, still short
  of the "40-100+" aspirational target in the original brief; do not present its 1.0
  precision/recall/F1 as general accuracy regardless of corpus size.
- `docker-compose.yml` now provisions a PostgreSQL service, but was not actually run
  end-to-end in this environment (no Docker daemon available).

Do not hide these limitations from the user. Recommended next task: wire the dashboard UI to
the new project/scan/history/diff/export API (the backend is ready and this is now the
single biggest gap between backend capability and what a judge can see), or validate SARIF
output against the official schema once it is reachable.

---

## Handoff addendum -- Prompt 2 (operator UI / PQC lab / demo path), unverified build

This addendum was written by an agent session with **no network access** (no
pip, no npm, no Docker daemon). Everything below was produced by static code
inspection and source modification only. See `CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md`
for what still needs to run on a real machine before trusting any of it.

### VERIFIED BY CODE INSPECTION (traced against actual source, not assumed)
- Backend API surface (`services/api/app/main.py`), persistence shape
  (`Scan.as_dict()` in `persistence.py`), capability report shape
  (`capability.py`), graph node/edge shape (`graph.py`), recommendation shape
  (`recommendations.py`), policy result shape (`change_control.py`) were all
  read directly and the new frontend types (`apps/web/lib/types.ts`) were
  written to match them field-for-field -- not invented.
- `samples/national_demo` exists in the repository and is a real directory
  with `bin/`, `certs/`, `container/`, `src/`, `requirements.txt`.
- `jobs.submit_scan_job` deletes its `root_dir` after the job runs, which is
  why `demo_seed.py` copies the fixture to a temp dir rather than pointing the
  job directly at the repository's own `samples/national_demo` copy.
- NIST FIPS 203/204/205 standard PQC object sizes used in `pqc_lab.py` were
  checked against public specification summaries via web search during this
  session (not recalled from unverified training-data memory), and are
  clearly source-labelled per algorithm/parameter-set.

### IMPLEMENTED BUT UNEXECUTED (written, never run)
- All new frontend pages/components under `apps/web/app` and
  `apps/web/components`.
- New backend modules `app/pqc_lab.py`, `app/demo_seed.py`, and the two new
  routes wired into `app/main.py`.
- New backend tests `tests/test_pqc_lab.py`, `tests/test_demo_seed.py`.
- New frontend tests under `apps/web/__tests__/` (Vitest + Testing Library).
- `apps/web/package.json` dependency additions (`cytoscape`,
  `@types/cytoscape`, `vitest`, `@testing-library/*`, `jsdom`) -- JSON-valid
  (checked with `python3 -c "import json; json.load(...)"`), never
  `npm install`ed.

### BLOCKED BY ENVIRONMENT (cannot be attempted here at all)
- `pip install -r services/api/requirements.txt` (no PyPI access).
- `npm install` in `apps/web` (no npm registry access).
- `pytest`, `npm run typecheck`, `npm test`, `npm run build`, ESLint.
- Docker Compose / PostgreSQL runtime verification (no Docker daemon in this
  container regardless of network).
- Real local PQC benchmarking (`app/pqc_lab.py` `_run_measurement`) -- no
  `liboqs-python` importable here, so `GET /api/v1/pqc/capability` will report
  `UNAVAILABLE` in this environment. This is architecturally wired to activate
  automatically once a real PQC library is importable on the verification
  machine; it does not need further code changes to "turn on".

### Known specific risk
None of the new TypeScript was type-checked (`tsc --noEmit` could not run).
The types were written carefully against the real backend contracts, but a
mechanical TypeScript error (a typo, a missing null-check under `strict:
true`) is possible and must be caught by `npm run typecheck` /
`npm run build` on the verification machine before this is judge-demo-ready.
