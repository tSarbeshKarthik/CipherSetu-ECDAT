# CipherSetu Runtime Verification Checklist

This build session had **no network access and no Docker daemon**. Every item below
was therefore implemented via static code inspection and source modification only,
never executed. Run these, in order, on a network-enabled machine (macOS/Linux,
Python 3.12, Node 20+) before treating this build as judge-demo-ready.

Each command lists its **success condition** -- what "this worked" honestly means.
No numeric results (test counts, pass rates, timings) are pre-filled here: record
the real output when you run it.

---

## 1. Python environment setup

```bash
cd CipherSetu_ECDAT_National_Build/services/api
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
```
**Success:** virtualenv created, `python3 --version` reports 3.12.x inside it.

## 2. Backend dependency install

```bash
pip install -r requirements.txt
```
**Success:** exits 0. `python3 -c "import fastapi, lief, cryptography, tree_sitter_language_pack, jsonschema, sqlalchemy, psycopg"` prints nothing (no ImportError).

## 3. Backend test suite

```bash
pytest -q
```
**Success:** all collected tests pass, including the two new files
`tests/test_pqc_lab.py` and `tests/test_demo_seed.py`. Record the exact
pass/fail count -- do not assume it matches any previously-reported number
until you've actually run it here.

## 4. Controlled benchmark corpus

```bash
python3 -m app.cli benchmark
```
**Success:** prints precision/recall/F1 and corpus size. Record the exact
numbers -- these supersede any number quoted in prior documentation.

## 5. national_demo end-to-end

```bash
python3 -m app.cli scan ../../samples/national_demo
```
**Success:** completes, reports the controlled demo finding categories (RSA/AES/SHA-256 usage,
a false positive correctly excluded, dependency/binary/certificate/container evidence,
and unresolved-role evidence where the structured analyzers cannot establish function).

## 6. Frontend dependency install

```bash
cd ../../apps/web
npm install
```
**Success:** exits 0, `node_modules/cytoscape` and `node_modules/vitest` exist.
The uploaded final archive's `package-lock.json` predates the new dashboard dependencies,
so this first `npm install` is expected to regenerate/update the lockfile. Keep that updated
lockfile before final certification; after that, `npm ci` must also succeed cleanly.

## 7. Frontend unit tests

```bash
npm test
```
**Success:** all files under `__tests__/` pass -- `RiskDimensions.test.tsx`,
`CapabilityHealthPanel.test.tsx`, `CbomPanel.test.tsx`,
`RecommendationWorkspace.test.tsx`, `FindingsExplorer.test.tsx`,
`GraphView.test.tsx`, `DiffPage.test.tsx`. These were WRITTEN BUT NOT EXECUTED
during the build session -- treat a failure as a real bug to fix, not a flake.

## 8. TypeScript check

```bash
npm run typecheck
```
**Success:** zero errors. This is the single highest-risk unverified item in
this build -- none of the new `.ts`/`.tsx` files were ever compiled. Expect to
fix at least minor type errors here.

## 9. Lint

This archive does **not yet declare ESLint in `package.json`**, so do not use `npx eslint`
as a hidden network fetch and then call linting reproducible. After `npm install`, first
configure/pin ESLint + Next's ESLint config in `devDependencies`, regenerate `package-lock.json`,
then run the repository's pinned lint script.

**Success:** lint dependencies are pinned in `package.json`/`package-lock.json` and the
configured lint command exits 0 with no errors. Until then, record this item as NOT CONFIGURED.

## 10. Production build

```bash
npm run build
```
**Success:** build completes; note any warning about `useSearchParams` needing
a Suspense boundary on `/diff` (a `<Suspense>` wrapper was already added --
confirm the warning is actually gone).

## 11. pip / npm audit

```bash
cd ../../services/api && pip check
cd ../../apps/web && npm audit
```
**Success:** `pip check` reports no broken requirements. Record (don't
suppress) any `npm audit` findings.

## 12. PostgreSQL runtime

```bash
cd CipherSetu_ECDAT_National_Build
export CIPHERSETU_DATABASE_URL=postgresql+psycopg://ciphersetu:ciphersetu@localhost:5432/ciphersetu
docker rm -f ciphersetu-pg 2>/dev/null || true
docker run -d --name ciphersetu-pg -e POSTGRES_USER=ciphersetu -e POSTGRES_PASSWORD=ciphersetu \
  -e POSTGRES_DB=ciphersetu -p 5432:5432 postgres:16
cd services/api && pytest -q tests/test_persistence_jobs.py
```
**Success:** schema creates, tests pass against real Postgres, not just
SQLite.

## 13. Docker Compose runtime

```bash
cd CipherSetu_ECDAT_National_Build
docker compose build
docker compose up -d
docker compose ps   # all services healthy
```
**Success:** web/API/PostgreSQL containers report healthy. CipherSetu currently
runs background jobs in the API process via its persisted thread-pool job runner; there is
no separate worker container in this architecture. Do not claim runtime verification from
Compose YAML parsing alone.

## 14. End-to-end scan through the running stack

Open the web UI, run `/demo`, confirm the scan completes and every tab
(Findings, Graph, Recommendations, CBOM, Policy, Export) renders real data.

**Success:** no console errors, no empty/placeholder values where the backend
should have real ones.

## 15. CBOM validation

```bash
curl -s http://localhost:8000/api/v1/scans/<scan_id>/export/cbom | python3 -m json.tool | head
```
**Success:** `cbom_valid` / dashboard CBOM tab shows VALID only if the
CycloneDX 1.6 schema validator actually passed.

## 16. Policy CLI

```bash
python3 -m app.cli policy <scan_id>
echo $?
```
**Success:** exit code 0 on pass, 1 on fail, matching the dashboard Policy tab.

## 17. SARIF export

```bash
curl -s http://localhost:8000/api/v1/scans/<scan_id>/export/sarif | python3 -m json.tool | head
```
**Success:** valid SARIF 2.1.0 structure; confirm whether official schema
validation is wired (see README/HANDOFF for the documented limitation) rather
than assuming it now is.

## 18. Hostile-input suite

```bash
cd services/api && pytest -q tests/test_security.py
```
**Success:** all pass -- ZIP/TAR traversal, symlink/hardlink, malformed
binary/cert/source/OCI, decompression bomb, unusual filenames all safely
rejected/contained.

## 19. PQC benchmark capability test

```bash
pip install liboqs-python   # or your chosen real local PQC implementation
python3 -c "from app.pqc_lab import pqc_capability; import json; print(json.dumps(pqc_capability(), indent=2))"
```
**Success (current repository state):** even if `oqs` becomes importable,
`status` remains `UNAVAILABLE` and `measured` remains `[]` until a verified
`_run_measurement` adapter actually produces real local measurements. This prevents
an importable library from being misreported as an operational benchmark capability.
To activate measurements, implement and test real `oqs.KeyEncapsulation` /
`oqs.Signature` calls (warmup + >=30 iterations + median/p95), then require non-empty
measured output before `status=AVAILABLE`.

**Success (default/no adapter):** `status` is `UNAVAILABLE` with a concrete reason,
`measured` is `[]`, and the frontend renders "NOT BENCHMARKED IN THIS ENVIRONMENT".

---

Record every actual result (pass/fail counts, exact precision/recall/F1,
build output, audit findings) in a fresh copy of this checklist or a dated
verification log -- do not overwrite this file with invented numbers.
