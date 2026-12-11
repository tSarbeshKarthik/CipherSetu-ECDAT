# CipherSetu ECDAT

**SIH 2026 — PS 26164 — Enterprise Cryptographic Discovery & Analysis Tool**

CipherSetu is a local-first cryptographic discovery, CBOM analytics, quantum-risk and post-quantum migration platform. It is designed to turn scattered cryptographic usage into an evidence-backed inventory, risk order and migration plan.

## What is implemented now

### Discovery
- Python AST-based crypto call detection.
- **Tree-sitter structural analysis for Java and C/C++**: detects actual crypto API *call sites* (`Cipher.getInstance(...)`, `Signature.getInstance(...)`, `KeyPairGenerator.getInstance(...)`, `KeyAgreement.getInstance(...)`, `MessageDigest.getInstance(...)`, `Mac.getInstance(...)`, selected BouncyCastle constructors, OpenSSL `EVP_*`/`RSA_*`/`ECDSA_*`/`ECDH_*`/`HMAC` calls, and libsodium `crypto_sign_*`/`crypto_box_*`/`crypto_scalarmult`/`crypto_generichash`) rather than matching arbitrary words. Because detection is driven by real syntax-tree call/invocation nodes, text inside comments and string literals is structurally invisible to the detector — `// RSA encryption happens elsewhere` and `const char *m = "AES-256-GCM";` produce zero findings, not filtered-out ones.
  - **Bounded constant resolution**: `String ALG = "AES/GCM/NoPadding"; Cipher.getInstance(ALG);` resolves `ALG` through a file-wide constant map (Java `final String` fields/locals, C/C++ `#define` and `const char*` declarations). An algorithm argument that can't be resolved this way produces no finding — CipherSetu does not guess.
  - **Bounded wrapper tracing** (depth 1): if a locally-defined function's body directly calls a recognised crypto API, a call site elsewhere in the same file that calls *that* function gets a secondary finding pointing at the underlying primitive, with a lower confidence and `metadata.wrapper_of` recording the chain.
  - **Cryptographic function resolution**: encryption vs decryption (via `Cipher.init(ENCRYPT_MODE/DECRYPT_MODE, ...)` or the enclosing `EVP_EncryptInit_ex`/`EVP_DecryptInit_ex` call) and signing vs verification (via `Signature.initSign/initVerify` or `RSA_sign`/`RSA_verify`/`ECDSA_sign`/`ECDSA_verify`) are distinguished where the evidence supports it. Where it doesn't — e.g. `Cipher.getInstance(...)` or `Signature.getInstance(...)` with no discoverable `init` call in the same file — the finding's `function` is set explicitly to `"unknown / unresolved"` rather than a guessed direction.
  - A file that Tree-sitter cannot parse falls back to the original line/regex heuristic rather than dropping evidence.
- Dependency discovery for Python, npm, Maven/Gradle and Go manifests.
- **Real LIEF-backed ELF/PE/Mach-O binary analysis**: resolves actual imported dynamic libraries and dynamic-symbol tables (e.g. a genuine `libssl.so` import, real `EVP_sha256`/`RSA_generate_key`/`ECDH_compute_key` dynamic symbols) rather than only scanning raw bytes. Falls back safely to byte/string heuristics for stripped binaries, truncated/malformed files, or formats LIEF cannot parse — so evidence is never silently dropped, only downgraded in confidence and explicitly marked `structured_parse: false`.
- Docker/OCI-style TAR scanning for package evidence.
- **Real X.509/PKCS8/PKCS12 certificate and key parsing** via the `cryptography` library: subject, issuer, validity window, expiry status, serial number, signature algorithm, public-key algorithm and exact key size/curve, self-signed detection. Encrypted private keys are recognised and flagged without ever attempting to decrypt them. When material is synthetic/malformed and cannot be structurally parsed (e.g. placeholder demo material), the scanner abstains to the previous header/byte heuristic at reduced confidence rather than fabricating fields. Raw key bytes are never retained in any finding — only algorithm/size/fingerprint metadata.

### Evidence and inventory
- Common evidence schema with source type, path, line, library, primitive, function, version/mode/key size, confidence and provenance.
- CycloneDX 1.6-style CBOM output.
- Cryptographic asset graph connecting application → source/library → crypto asset.

### Risk and migration
- Business-context model: sensitivity, data lifetime, criticality, migration time, internet exposure and compliance requirement.
- **Separated risk dimensions.** Quantum migration urgency, business impact, classical/legacy weakness, evidence confidence, Mosca timing and HNDL exposure are each reported as their own typed field rather than collapsed into one number. The key invariant: **business criticality raises consequence, it never manufactures quantum vulnerability.** A critical-tier system using AES or SHA-256 is reported as critical business impact *and* P3 quantum migration urgency — it does not become an urgent PQC migration target just because the business context is critical.
  - `quantum_migration_score` / `quantum_priority` — PQC migration urgency only. A finding that is not quantum-vulnerable is hard-capped below the P1 band regardless of business context.
  - `business_impact_score` / `business_impact_level` — organisational consequence, on its own axis.
  - `classical_security_status` — present-day, non-quantum health (`classically-broken` for MD5/DES, `deprecated` for SHA-1/3DES/DSA, `acceptable`, `quantum-safe-standard` for ML-KEM/ML-DSA/SLH-DSA). MD5 is visibly broken *today* without inflating its quantum migration score.
  - `evidence_confidence` / `evidence_actionability` — `confirmed`, `verify-recommended`, or `investigation-required`. A low-confidence heuristic hit retains its severity (still flagged vulnerable, still HNDL-relevant) but is explicitly *not* an execution-grade migration order: it is reported as "potentially severe if confirmed".
  - The legacy `score` / `priority` fields are retained for API/frontend compatibility and are exact mirrors of `quantum_migration_score` / `quantum_priority`.
- **Mosca scenario analysis, not prediction.** Every finding exposes `mosca_scenarios` evaluating `data lifetime + migration time > horizon` across 5/10/15/20-year horizons plus the caller's selected horizon. No CRQC arrival date is claimed anywhere. Worked example: lifetime 8y + migration 3y = 11y exposure → at risk at 5y and 10y, not at 15y or 20y.
- **Corrected harvest-now-decrypt-later semantics.** HNDL is a three-state field (`applicable` / `not-applicable` / `unresolved`), not a bare boolean guess. It applies only where future decryption of confidential material is meaningful — resolved encryption, decryption, public-key encryption, or key agreement/establishment on a quantum-vulnerable primitive with a long-lived data window. Signing, signature verification, hashing and MAC are `not-applicable` (the quantum concern there is forgery, not retrospective disclosure). Key generation alone, bare certificate/public-key metadata, and the combined legacy `public-key / signature` label are `unresolved` — neither proven nor ruled out — rather than silently `true`. Each verdict carries an `hndl_rationale` explaining it.
- P0/P1/P2/P3 quantum migration priority queue.
- Function-aware PQC/hybrid recommendations for RSA/ECDH/ECDSA/EdDSA-family migration.
- **RSA recommendations require a resolved function.** An RSA finding whose function is unresolved (e.g. bare `RSA key generation`, or an unresolved `Signature`/`Cipher` call) now returns `status: "abstain"` with `candidate: "ABSTAIN / FUNCTION UNRESOLVED / NEEDS CORRELATION"` instead of guessing ML-KEM. Only once the evidence resolves to an encrypt/decrypt/agreement role (→ ML-KEM) or a sign/verify role (→ ML-DSA/SLH-DSA) does CipherSetu emit a specific candidate with `status: "resolved"`. ECDSA/DSA/EdDSA (inherently signature-only) and ECDH/DH/X25519/X448 (inherently key-agreement-only) are not ambiguous and are not affected by this gate.

### Governance
- CBOM diff engine.
- CI-style policy gate for newly introduced quantum-vulnerable findings.
- Markdown report generator.
- Static-only safety posture: scanned application code is never executed.

### UI
- Next.js dashboard scaffold for repository upload, business context, summary metrics, priority queue and evidence table.

## Verified tests

Backend test suite currently passes (verified from a clean virtualenv):

```text
99 passed
```

This includes structured X.509/key parsing (`tests/test_certificates.py`), LIEF-backed
binary symbol/library resolution (`tests/test_binary_lief.py`), Tree-sitter structural
source analysis for Java/C/C++ — direct call detection, constant resolution, wrapper
tracing, function-direction resolution, false-positive resistance, and the RSA
abstain-on-unresolved-function fix (`tests/test_treesitter_analysis.py`) — and the
separated risk-dimension model (`tests/test_risk_model.py`: business context not
manufacturing quantum urgency, function-specific HNDL semantics, multi-horizon Mosca
scenarios, classical-vs-quantum separation, and evidence-confidence gating), in addition to
the original 8 tests, **plus** (added in the backend-completion pass, see "Backend
completion pass" below): real CycloneDX 1.6 schema validation, deep Docker/OCI container
reconstruction and security, versioned risk policy, cross-layer graph correlation,
persistence/background jobs, the full project/scan API lifecycle, the CI policy gate CLI,
SARIF export, secret-redaction regression, and the expanded 24-item benchmark corpus.

The Next.js dashboard scaffold (`apps/web`) currently installs (`npm install`) and builds
(`npm run build`) cleanly in this environment, unchanged by the backend pass (it only calls
the preserved `/api/v1/scans/archive` endpoint; the new project/job/history endpoints are
not yet wired into the UI — see "Remaining gaps").

Seeded source corpus (expanded from 7 to 24 labelled cases across Python/Java/C++ — see
"Backend completion pass") currently reports:

```text
precision = 1.0000
recall    = 1.0000
F1        = 1.0000
```

These numbers apply **only to the included small seeded corpus**, not to real-world accuracy. Do not present them as general accuracy claims.

Note: `samples/national_demo` intentionally contains synthetic/placeholder certificate and
binary material (not valid DER/PEM bytes, not a real ELF), so it still exercises the
heuristic fallback path rather than the new structured LIEF/X.509 parsers. The structured
parsers activate automatically on real-world binaries and certificates — see
`tests/test_certificates.py` and `tests/test_binary_lief.py` for demonstrations against
genuinely parseable material.

The richer `samples/national_demo.zip` exercises all five evidence layers and currently yields:

- 15 findings
- 8 source findings
- 1 dependency finding
- 4 binary findings
- 1 container finding
- 1 key/certificate finding
- 5 quantum-vulnerable findings under the demo corpus

(Previously 16/9/6 respectively under the old line/regex C/C++ scanner. The count dropped by
one *source* finding because `samples/national_demo/src/cpp/tls.cpp` contains `int x =
EVP_PKEY_RSA;` — a bare reference to an OpenSSL type constant, not a call to any
cryptographic function. The old regex scanner matched the substring `evp_pkey_rsa` anywhere
in the line and reported it as RSA usage; the new Tree-sitter analyzer only reports actual
call/invocation nodes, so this is no longer reported. This is a deliberate accuracy fix, not
a regression — see HANDOFF.md.)

## Backend completion pass (this build)

Starting from the verified 49-test baseline above, this pass added the following. Each
item is backed by real, passing tests (not just written and asserted-away) — see the
file named for exact coverage.

- **Real CycloneDX 1.6 CBOM validation** (`app/cbom_validate.py`, `app/schemas/cyclonedx/`).
  The official CycloneDX 1.6 JSON Schema is vendored (extracted from the `cyclonedx-python-lib`
  PyPI package, with attribution in `app/schemas/cyclonedx/ATTRIBUTION.md`) and used with
  `jsonschema` to genuinely validate generated CBOM documents — previously the CBOM was only
  CycloneDX-*shaped*. Fixed real conformance bugs found in the process: `ML-KEM` was mapped to
  the `key-agree` primitive instead of the correct `kem`; `algorithmFamily` was invented inside
  the schema-defined `algorithmProperties` object instead of using the legal `properties`
  extension mechanism. Added `deterministic=True` CBOM generation (stable serial number and
  ordering derived from content) for meaningful diffing. Tests: `tests/test_cbom_validation.py`.
- **Deep Docker/OCI container engine** (`app/container_image.py`, rewritten `app/container_scan.py`).
  Reconstructs the logical filesystem of a docker-save TAR export or an OCI Image Layout
  (directory or tar-wrapped), applying layers in order and honouring whiteout semantics
  (`.wh.<name>` file whiteouts, `.wh..wh..opq` opaque-directory whiteouts). The existing
  source/binary/certificate analyzers are then run against that reconstructed filesystem
  (not a separate, weaker detector), with full provenance retained: image → layer digest →
  path → parser → evidence. Real dpkg/APK package-metadata parsing (name/version, never
  executed) is included. Path traversal, symlink/hardlink following, oversized members and
  decompression bombs are rejected with the same posture as the existing ZIP path. Tars that
  are not a recognised docker-save/OCI image still use the original lightweight text-hint
  fallback (preserves the old synthetic fixture's behaviour exactly). Tests: `tests/test_container_deep.py`.
- **Versioned, configurable risk policy** (`app/risk_policy.py`). Every numeric weight
  previously hard-coded in `app/risk.py` now lives in a `RiskPolicy` model; the default
  policy's values are byte-identical to the old constants (verified: the full risk-model
  test suite and the documented national_demo risk table are unchanged). `policy_version`
  is now recorded on every `RiskResult`. Tests: `tests/test_risk_policy.py`.
- **Capability health** (`app/capability.py`). Real, per-request checks for Python AST,
  Tree-sitter, LIEF, cryptography/X.509, the container parser, the CycloneDX validator, the
  database, and the risk engine, each AVAILABLE/DEGRADED/UNAVAILABLE with a concrete fallback
  description — not a static list of what the codebase theoretically supports. Exposed at
  `GET /api/v1/system/capabilities`.
- **Persistence** (`app/persistence.py`). SQLAlchemy models (`Project`, `Scan`, `ScanJob`) —
  SQLite by default, PostgreSQL via `DATABASE_URL` (the target deployment; wired into
  `docker-compose.yml`'s new `db` service). Tests: `tests/test_persistence_jobs.py`.
- **Background scan jobs** (`app/jobs.py`). A dependency-free, thread-pool-based job runner
  (no broker required — works air-gapped out of the box) with QUEUED → RUNNING →
  COMPLETED/FAILED/CANCELLED lifecycle, persisted. Known limitation: cancellation is only
  effective while a job is still QUEUED (see "Remaining gaps").
- **Cross-layer asset graph correlation** (rewritten `app/graph.py`). Raw evidence
  (one node per finding-level primitive/function/mode/key-size actually observed) is now kept
  explicitly separate from correlated logical assets. Correlation only fires when findings
  share **both** an attributed library/provider **and** the same primitive **across at least
  two different evidence layers (e.g. source + binary)** — deliberately conservative, so two
  unrelated AES usages that merely share a primitive name are never merged, per the original
  anti-pattern warning. Container findings get `container-image`/`image-layer` nodes. Every
  correlated node records its supporting `finding_id`s and the exact rule that fired. Tests:
  `tests/test_graph_correlation.py`.
- **CI policy gate CLI** (`app/cli.py`, `python -m app.cli scan <path>`). Deterministic exit
  codes: `0` policy pass, `1` policy fail, `2` the scan itself could not be completed.
  Configurable failure conditions: confirmed quantum-vulnerable use, classically
  broken/deprecated primitives, invalid CBOM. Can emit JSON, SARIF and CBOM outputs. Verified
  against `samples/national_demo` (fails, exit 1, 5 RSA violations) and a clean tree (passes,
  exit 0). Tests: `tests/test_cli.py`.
- **SARIF 2.1.0 export** (`app/sarif.py`). Covers source-type findings (the only ones with a
  file/line location). Severity derived from `quantum_status`. Structurally tested against the
  SARIF 2.1.0 shape (not yet validated against the full official SARIF schema — see "Remaining
  gaps"). Tests: `tests/test_sarif.py`.
- **Full versioned project/scan API** (`app/main.py`): `POST/GET /api/v1/projects`,
  `POST /api/v1/projects/{id}/scans` (submits a background job), `GET /api/v1/scans/{id}/status`,
  `GET /api/v1/scans/{id}/result`, `GET /api/v1/projects/{id}/scans` (history),
  `POST /api/v1/projects/{id}/rescan`, `GET /api/v1/scans/diff?before_scan_id=&after_scan_id=`
  (proves whether remediation reduced risk), per-field results
  (`.../findings`, `.../graph`, `.../risk`, `.../recommendations`, `.../policy`), and exports
  (`.../export/cbom`, `.../export/sarif`, `.../export/report`). The original synchronous
  `POST /api/v1/scans/archive` endpoint is preserved unchanged for existing callers (including
  the frontend). Verified end-to-end (project → job → persistence → history → diff → export) in
  `tests/test_api_e2e.py`.
- **Benchmark corpus expanded from 7 to 24 labelled cases** (`samples/seeded/`) across
  Python/Java/C++: added AES-CBC, ECDH, ECDSA, SHA-1, MD5, HMAC, ChaCha20 and BouncyCastle
  positives, plus 4 new hard-negative files (comments, dead/`#if 0` code, and identifiers that
  merely *look* cryptographic — `aes_of_the_covenant()`, `DesPlainesRiverGauge`, etc. — with no
  actual call site). Precision/recall/F1 remain 1.0 on the expanded corpus. Tests:
  `tests/test_benchmark_corpus.py`.
- **Secret-redaction regression test** confirming no raw PEM private-key body ever appears in
  findings/CBOM/graph output (`tests/test_security.py`).
- **`docker-compose.yml`** now includes a `db` (PostgreSQL 16) service wired to the API via
  `DATABASE_URL`, matching the persistence layer's target deployment.

### Remaining gaps (explicitly, per completion standard)

- **Frontend is not wired to the new project/job/history/diff/export API.** It still only
  calls the original synchronous `/api/v1/scans/archive` endpoint. The backend surface exists
  and is tested; the dashboard UI to browse projects/history/diffs is Prompt 2 (UI) work.
- **SARIF output is structurally tested but not validated against the official SARIF 2.1.0
  JSON Schema** (unlike CBOM, which has real schema validation). No pip package with a bundled
  SARIF schema was available in this environment; fetching the canonical schema was blocked by
  this environment's network egress allowlist.
- **Background job cancellation only works while QUEUED.** A already-RUNNING synchronous scan
  cannot be cooperatively interrupted; for very large repositories this is a real limitation.
- **Job execution does not survive a process restart mid-scan.** A RUNNING job orphaned by a
  process crash/restart is not automatically requeued.
- **Cross-layer correlation covers one conservative rule** (shared library + shared primitive
  across evidence layers). Richer rules (e.g. purl/manifest-version matching, transitive
  dependency correlation) are not implemented.
- **No real Postgres integration test was run** (no Postgres server available in this
  environment); the SQLAlchemy models and `DATABASE_URL` switch are exercised only against
  SQLite. `psycopg[binary]` is declared in `requirements.txt` and the driver imports cleanly.
- Docker Compose itself was not actually run end-to-end in this environment (no Docker
  daemon available); the compose file and Dockerfiles were reviewed and updated but not
  executed. Commands to verify locally are in "Run on macOS" / "Run with Docker" below.
- The remaining un-started items from the original 46-section backend-completion brief:
  full SBOM/CBOM `relationships` graph fields beyond what's listed above, richer
  RPM package parsing (dpkg/APK only), nested-archive-within-container abuse tests beyond
  what `tests/test_container_deep.py` covers, and knowledge-base version *display* beyond
  the `knowledge_base_version` string already recorded on every scan.



### API

```bash
cd services/api
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000/docs`.

### Web

In a second terminal:

```bash
cd apps/web
npm install
npm run dev
```

Open `http://127.0.0.1:3000`.

### Best current demo input

Upload:

```text
samples/national_demo.zip
```

Use business context:

```json
{
  "data_sensitivity": "critical",
  "data_lifetime_years": 15,
  "business_criticality": "critical",
  "migration_time_years": 3,
  "internet_exposed": true,
  "compliance_required": true
}
```

and a quantum-horizon scenario of `10` years.

## Security constraints already enforced

- ZIP path traversal rejection.
- ZIP symlink rejection.
- archive size and file-count limits.
- no scanned-code execution (including container image content — images are reconstructed
  and statically analyzed, never run).
- Docker-save/OCI layer TAR traversal, symlink/hardlink, oversized-member and
  decompression-bomb rejection (`app/container_image.py`).
- secret/key bytes are not returned in findings (regression-tested).
- bounded binary/container member sizes.
- confidence-based evidence rather than unsupported certainty.

## CI policy gate

```bash
cd services/api
python -m app.cli scan /path/to/repo --json result.json --sarif result.sarif.json --cbom result.cbom.json
```

Exit codes: `0` pass, `1` policy violations found, `2` the scan itself failed (bad path,
internal error). See `app/cli.py --help`-equivalent flags for disabling individual gate
conditions (`--no-fail-quantum-vulnerable`, `--no-fail-classically-broken`,
`--no-fail-invalid-cbom`).

## Important

This is now a **complete-product codebase in progress**, not a throwaway prototype. The remaining work is tracked in `HANDOFF.md` and should be implemented without deleting or weakening the existing security/evidence model.

---

## Operator dashboard (this build)

The Next.js app under `apps/web` is now a multi-page operator dashboard, not a
single quick-scan form:

- `/` — Projects: list/create projects.
- `/projects/[id]` — scan history, new-scan/rescan submission (with explicit
  operator-supplied business context), scan comparison selection.
- `/scans/[id]` — persisted scan view. Polls `GET /api/v1/scans/{id}/status`
  honestly (QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED, no fake progress %),
  then renders the full scan workspace: Overview, Findings (filterable table +
  evidence/reasoning detail drawer), Asset graph (Cytoscape.js -- raw evidence
  vs correlated-asset nodes, node/edge selection with evidence and correlation
  rule), Recommendations (ACTIONABLE vs ABSTAIN/NEEDS CORRELATION), CBOM
  (validation status + component list + download), Policy (live CI policy gate
  result), Export (CBOM/SARIF/report/findings/risk/recommendations/graph JSON).
- `/quick-scan` — the original unsaved synchronous scan flow, reusing the same
  scan workspace (with Policy/backend-generated exports disabled, since those
  require a persisted scan_id; raw JSON downloads still work).
- `/demo` — seeds `samples/national_demo` into a project explicitly named
  "CipherSetu National Demo (CONTROLLED DEMO DATA)" via `POST
  /api/v1/demo/seed`, then opens the resulting scan. Safe to re-run.
- `/pqc-lab` — PQC Migration Lab. Calls `GET /api/v1/pqc/capability`
  (`app/pqc_lab.py`). Reports real local-measurement availability honestly
  (UNAVAILABLE in this repository's default environment, since no
  liboqs-python is vendored/installed) and separately lists NIST
  FIPS 203/204/205 standard object sizes, explicitly labelled as
  specification values, never mixed with a `measured` table. Merely importing a PQC
  library is not enough to mark benchmarking AVAILABLE; availability requires actual
  non-empty measurements from a verified adapter.
- `/diff?before=<scan_id>&after=<scan_id>` — remediation comparison via
  `GET /api/v1/scans/diff`: added/removed findings, priority deltas, CBOM
  diff. No invented "risk reduction %".

New backend endpoints added to support the dashboard:
`POST /api/v1/demo/seed`, `GET /api/v1/pqc/capability` (see `app/demo_seed.py`,
`app/pqc_lab.py`).

See `CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md` for the exact commands to
install dependencies and run the full test/build/verification suite on a
network-enabled machine. A later static pre-verification audit could execute the
Python suite only in a **degraded** environment (Tree-sitter/LIEF unavailable), so
those results are not a substitute for the required full-capability run. Docker and
the final Next.js dependency/build stack still require runtime certification.
