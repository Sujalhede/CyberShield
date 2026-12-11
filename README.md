# CyberShield

CyberShield is a network threat investigation and detection evaluation platform. It brings Suricata alerts, Zeek network context, and machine-learning flow predictions into one investigation workspace. Analysts can trace an incident back to its evidence, record feedback, and rehearse containment with an audit trail.

**Start here** · [Quickstart](#quickstart) · [College Lab demo](#college-lab-demo) · [Implementation phases](#implementation-phases) · [Benchmark results](#benchmark-results) · [Verification](#verification)

## Architecture overview

```mermaid
flowchart TD
    S["Suricata EVE alerts"] --> E["Event normalization and storage"]
    Z["Zeek connection and DNS context"] --> E
    M["Flow validation and ML inference"] --> E
    E --> C["Asset-aware incident correlation"]
    C --> I["Investigation workspace"]
    I --> R["Audited simulated response"]
    I --> F["Analyst feedback"]
```

The event pipeline normalizes timestamps to UTC, deduplicates events by SHA-256 identity, and retains missing-field information. The dashboard keeps the `live`, `replay`, and `demo` streams separate. Incident priority incorporates asset criticality and corroborating evidence. Model confidence appears as a separate value.

| Area | Stack |
| --- | --- |
| API and streaming | Python, FastAPI, WebSockets, JWT, bcrypt |
| Persistence | SQLAlchemy, SQLite by default |
| Detection | Scapy, HTTP/DNS inspectors, scikit-learn, XGBoost, LightGBM |
| Dashboard | Next.js, React, TypeScript, Tailwind CSS |
| Evaluation | Synthetic fixtures, labeled incident scenarios, pytest |

## Quickstart

Run the commands from a checkout containing the Phase 1–6 implementation. Use Python 3.12, Node.js, and npm. On Windows, start the API from the repository root in PowerShell.

```powershell
python -m venv .venv
Set-Location backend
..\.venv\Scripts\python.exe -m pip install -r requirements.txt

$env:ENVIRONMENT = "development"
$env:ENFORCEMENT_MODE = "detect-only"
$env:FRONTEND_URL = "http://localhost:3000"
..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

On Linux or macOS, create the virtual environment with `python3 -m venv .venv`. From `backend/`, use `../.venv/bin/python` and set the same variables with `export`.

From the repository root in a second terminal:

```sh
cd frontend
npm ci
npm run dev
```

Open [CyberShield](http://localhost:3000/login) and sign up as an **Analyst** to run the demo. The API reference is available at [FastAPI docs](http://127.0.0.1:8000/docs).

| Setting | Purpose |
| --- | --- |
| `ENVIRONMENT` and `JWT_SECRET_KEY` | Development can generate a temporary signing key. Production requires an explicit secret. |
| `DATABASE_URL` | Defaults to `sqlite:///./cybershield.db`, relative to the backend process directory. |
| `FRONTEND_URL` | Set to the frontend origin for CORS. |
| `ENFORCEMENT_MODE` | Use `detect-only` for the College Lab walkthrough. |
| `NEXT_PUBLIC_API_URL` | Frontend API URL. Defaults to `http://127.0.0.1:8000`. |
| `EMAIL_SENDER` and `EMAIL_PASSWORD` | Optional SMTP reporting configuration. |

See [backend/.env.example](backend/.env.example) for the production environment template.

## College Lab demo

1. Sign in as an Analyst and select **Seed College Lab Demo** in the navigation. Repeated seeding deduplicates the demo records.
2. Open **Dashboard**, then select **Seeded Demo (College Lab)**. Open **Incidents** and select the incident for `Lab-PC-14`.
3. Review the timeline, Suricata alert evidence, ML feature attribution, and read-only Zeek context. Generate the deterministic incident brief and follow its event IDs back to the underlying evidence.
4. Propose a simulated response, then record an approval or rejection with a reason. Dismiss the benign `Lab-PC-02` incident with a reason.
5. Open **Replay & Benchmarks** to replay `college_lab` or benchmark `hybrid_eval_campus`. Open **Detector Health** to inspect latency, missing features, and distribution shift.

## Implementation phases

| Phase | Implementation in this checkout | Evidence |
| --- | --- | --- |
| **1. Audit** | Reviewed the FastAPI backend, JWT auth, SQLite schema, simulator, packet capture, model artifacts, and dashboard. The audit found missing or incompatible model files, preprocessing leakage, silent benign fallback, and transient investigation state. | [API entry point](backend/main.py) · [Model detector](backend/ml_detector.py) |
| **2. Reliable event pipeline** | Added persisted events, incidents, and assets, idempotent schema migrations, Suricata and Zeek import, stream isolation, and JWT role checks. The prediction API returns `422` for invalid features and `503` when inference is unavailable. | [Event pipeline](backend/event_pipeline.py) · [Phase 2 tests](backend/tests/test_phase2_pipeline.py) |
| **3. Incident investigation** | Correlates alerts by asset, network identifiers, and time window. Records correlation reasons and incident priority. Adds separate rule and ML evidence, Random Forest tree-path attribution, labeled heuristic checks, and a deterministic brief with event references. | [Correlation](backend/correlation.py) · [Phase 3 tests](backend/tests/test_phase3_incidents.py) |
| **4. Analyst response and feedback** | Adds incident workflow transitions, reasoned dismissal, and a simulated containment approval trail with idempotency keys. Analyst feedback is stored separately from ground truth. Threshold preview leaves configuration unchanged until an explicit save. | [Response routes](backend/routes_responses.py) · [Phase 4 tests](backend/tests/test_phase4_responses.py) |
| **5. Replay and evaluation** | Splits training, validation, and holdout before scaling or resampling. Tunes thresholds on validation and reports results on holdout. Adds deterministic replay, configurable fusion, and persisted benchmark runs. | [Ensemble trainer](backend/train_ensemble.py) · [Phase 5 tests](backend/tests/test_phase5_replay_benchmark.py) |
| **6. Health and College Lab demo** | Adds detector health metrics, the dashboard navigation, and an idempotent seeded workflow that covers investigation, simulated response, dismissal, and benchmarking. | [Health routes](backend/routes_health.py) · [Phase 6 tests](backend/tests/test_phase6_health_demo.py) · [Workflow test](backend/tests/test_e2e_workflow.py) |

## Interfaces

| Interface | Path or endpoint | Purpose |
| --- | --- | --- |
| Sign in and dashboard | `/login`, `/dashboard` | Access the workspace, switch streams, and view alerts |
| Incidents and assets | `/incidents`, `/incidents/[id]`, `/assets` | Investigate evidence and manage asset context |
| Replay and detector health | `/replay`, `/health` | Run benchmarks, preview thresholds, and review detector status |
| Suricata import | `POST /api/import/suricata` | Import EVE JSON arrays or JSONL |
| Zeek import | `POST /api/import/zeek` | Import read-only `conn.log` and `dns.log` context from JSON or TSV |
| Flow prediction and streaming | `POST /predict`, `/ws/stream` | Classify flow records and stream authorized events |

The repository separates the [backend](backend/) API, persistence, and evaluation code from the [frontend](frontend/) workspace. [Fixtures](backend/fixtures/) contain the College Lab scenarios and the saved threshold evaluation set. [Tests](backend/tests/) cover the phase workflows.

## Benchmark results

Reported run on the **synthetic one-hour `hybrid_eval_campus` fixture** with ML threshold `0.65` and the `union` fusion policy. The fixture contains four labeled incidents. Mean time to detection (TTD) includes detected incidents. Misses appear in a separate column.

| Mode | TP | FP | FN | Precision | Recall | F1 | False alerts/hr | Mean TTD | Missed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `suricata_only` | 2 | 1 | 2 | 0.6667 | 0.50 | 0.5714 | 1.0 | 16.00 s | 2 |
| `ml_only` | 2 | 0 | 2 | 1.0000 | 0.50 | 0.6667 | 0.0 | 7.50 s | 2 |
| `hybrid` | 3 | 1 | 1 | 0.7500 | 0.75 | 0.7500 | 1.0 | 8.33 s | 1 |

The Random Forest baseline matched `ml_only` on this fixture. Hybrid fusion caught one additional incident compared with Suricata alone and missed `EVAL-GT-04`. These measurements describe the synthetic scenario.

To reproduce the replay benchmark, select `hybrid_eval_campus` on **Replay & Benchmarks** and use the threshold and policy above. The evaluator also supports `corroborated_or_high_conf` and `weighted_score`.

### Model training

From `backend/`, make the repository's training CSVs available under `data/` and use the backend virtual environment.

```sh
python model_training.py
python train_ensemble.py
python evaluate_ensemble.py
```

These commands train the Random Forest baseline, train and export the stacked ensemble bundle, and compare detector results on holdout data. The included training generators produce synthetic data. Use [the threshold preview fixture](backend/fixtures/saved_eval_set.json) when rehearsing configuration changes.

## Verification

The recorded verification run reported **17 passing backend tests**, **zero errors on targeted frontend ESLint and TypeScript checks**, and a **successful Next.js production build**.

```sh
# From backend/, with the virtual environment active
python -m pytest tests/ -v

# From frontend/, after npm ci
npx eslint app/login/page.tsx app/dashboard/page.tsx app/assets/page.tsx app/incidents/page.tsx "app/incidents/[id]/page.tsx" app/replay/page.tsx app/health/page.tsx components/AppShell.tsx components/IPJail.tsx lib/api.ts lib/types.ts
npx tsc --noEmit
npm run build
```

- **Live Windows capture remains unverified.** When packet capture is unavailable, the sniffer can fall back to generated flows. Use imports or replay for a reproducible demo.
- **The analyst response workflow is simulated.** Audit entries marked `SIMULATED_ONLY` describe simulated containment.
- **External services and browser verification are pending.** The recorded run exercised the deterministic brief and API workflow. It did not exercise an external brief provider, SMTP delivery, or an interactive browser walkthrough. Legacy frontend lint issues were reported outside the targeted files.
