# CyberShield — Explainable Network Threat Investigation & Evaluation Platform

CyberShield is a defensive network threat investigation and hybrid-detection evaluation platform designed for **college / small-business IT administrators** and **detection engineers**.

**Maintainer:** [Sujal Hede](https://github.com/Sujalhede) · **Development branch:** [`feature/live-sniffer`](https://github.com/Sujalhede/CyberShield/tree/feature/live-sniffer)

- **For IT Administrators:** Open a single correlated incident, inspect the affected device (`Asset` criticality), see **rule evidence** vs **ML model evidence** (with tree-path feature attribution separated from heuristic thresholds), review a read-only grounded incident brief, and record an audited **simulated containment** decision.
- **For Detection Engineers:** Replay recorded multi-source captures deterministically, preview threshold changes against a saved evaluation set without mutating live config, and benchmark **Suricata-only**, **ML-only**, and **Hybrid (Combined)** detection side-by-side.

> [!NOTE]
> **Simulated Response Safety:** By default (`ENFORCEMENT_MODE=detect-only`), CyberShield **does not modify host firewall rules**. All containment proposals, approvals, and IP Jail entries are explicitly recorded as `SIMULATED_ONLY`.

## Architecture

```mermaid
flowchart TD
    Traffic["Live capture or simulated flows"] --> Detection["Flow features and ML detection"]
    Logs["Suricata or Zeek logs"] --> Events["Normalized event pipeline"]
    Fixtures["Replay fixtures"] --> Events
    Detection --> Events
    Events --> Store["Event, asset, and incident store"]
    Store --> Investigation["FastAPI and authenticated WebSocket"]
    Investigation --> Dashboard["Next.js analyst dashboard"]
    Dashboard --> Response["Simulated response and analyst feedback"]
    Response --> Store
```

| Layer | Implementation |
| --- | --- |
| Dashboard | Next.js, React, TypeScript, Tailwind CSS, Recharts, and Leaflet |
| API and access | FastAPI, Pydantic, JWT roles, and authenticated WebSocket streams |
| Persistence | SQLAlchemy, SQLite by default, and a configurable `DATABASE_URL` |
| Capture and ingestion | Scapy, simulated flows, Suricata EVE JSON, and Zeek JSON or TSV |
| Detection | Random Forest baseline, stacked ensemble with Random Forest, XGBoost and LightGBM plus a logistic regression meta-classifier, and Isolation Forest for anomaly scoring |

## Implementation phases

The milestones below describe the current development checkout. The verification column identifies the relevant code or tests.

| Phase | Deliverables | Verification |
| --- | --- | --- |
| **1. Foundations and baseline** | FastAPI and Next.js application, authentication, SQLite persistence, baseline flow classification, simulator, and live dashboard. | [API](backend/main.py), [database](backend/database.py), and [simulator](backend/sim_engine.py). |
| **2. Ingestion and stream isolation** | Canonical event schema, Suricata and Zeek import, deduplication, isolated streams, and authenticated event delivery. | [Event pipeline](backend/event_pipeline.py) and [Phase 2 tests](backend/tests/test_phase2_pipeline.py). |
| **3. Incidents and assets** | Asset inventory and criticality, incident correlation and priority, investigation evidence, briefs, and workflow updates. | [Correlation](backend/correlation.py) and [Phase 3 tests](backend/tests/test_phase3_incidents.py). |
| **4. Simulated response and feedback** | Analyst-reviewed containment, audited decisions, duplicate-action protection, feedback labels, and threshold preview and save. | [Response API](backend/routes_responses.py) and [Phase 4 tests](backend/tests/test_phase4_responses.py). |
| **5. Replay and benchmarks** | Deterministic replay controls, three-mode comparison, persisted benchmark results, and scenario-grouped evaluation splits. | [Replay engine](backend/replay_engine.py), [benchmark engine](backend/benchmark_engine.py), and [Phase 5 tests](backend/tests/test_phase5_replay_benchmark.py). |
| **6. Detector health and college lab demo** | Model availability, latency, feature drift, detector selection, and a seeded investigation scenario for Lab-PC-14. | [Health and demo API](backend/routes_health.py), [demo seed](backend/demo_seed.py), and [Phase 6 tests](backend/tests/test_phase6_health_demo.py). |

Validation on representative network data remains open. The bundled demo and benchmark fixtures are synthetic.

## Windows PowerShell setup

### Prerequisites
- **Python 3.12** (`python` with FastAPI, scikit-learn, XGBoost, LightGBM, SQLAlchemy, pytest)
- **Node.js 20+** and **npm**

### Backend Setup & Training (PowerShell)
```powershell
git clone --branch feature/live-sniffer https://github.com/Sujalhede/CyberShield.git
cd CyberShield
python -m venv .venv
cd backend

# Install Python dependencies and select local demo settings.
..\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:ENVIRONMENT = 'development'
$env:ENFORCEMENT_MODE = 'detect-only'

# Train the ensemble if you need ML inference and the bundle is unavailable.
# ..\.venv\Scripts\python.exe train_ensemble.py

..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

### Frontend Setup (New PowerShell Window)
```powershell
# Run from the repository root.
cd frontend
npm ci
npm run dev
```
Open the [dashboard](http://localhost:3000) and the [FastAPI docs](http://127.0.0.1:8000/docs). The API exposes a [health endpoint](http://127.0.0.1:8000/api/health) for startup checks.

---

## Environment variables

Use [backend/.env.example](backend/.env.example) as the reference for `backend/.env`. For Docker, configure that file with a private signing secret and run `docker compose up --build` from the repository root.

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | Set `production` to enforce explicit `JWT_SECRET_KEY` |
| `JWT_SECRET_KEY` | Ephemeral in dev | Required HS256 signing secret in production |
| `DATABASE_URL` | `sqlite:///./cybershield.db` | SQLAlchemy DB connection string |
| `ENFORCEMENT_MODE` | `detect-only` | Keep `detect-only` for simulated containment workflow |
| `FRONTEND_URL` | `http://localhost:3000` | Allowed CORS origin |
| `AI_BRIEF_API_URL` | *(unset)* | Optional read-only AI brief provider URL; deterministic brief is used when unset |
| `EMAIL_SENDER` / `EMAIL_PASSWORD` | *(unset)* | Optional SMTP summary reporting credentials |

Frontend (`frontend/.env.local`):
- `NEXT_PUBLIC_API_URL=http://127.0.0.1:8000`

---

## College lab demo walkthrough

1. Navigate to `/login`, register an **Analyst** account (12+ character password), and sign in to reach **Overview** (`/dashboard`).
2. Click **Seed College Lab Demo** in the top navigation bar (idempotent — safe to click repeatedly).
3. Switch the Overview stream selector to **Seeded Demo (College Lab)** to inspect isolated demo traffic without mixing with live or replay streams.
4. Open **Incidents** (`/incidents`):
   - **Grouped Threat (`Lab-PC-14`)**: Click **Investigate** to open `/incidents/[id]`. Inspect the affected asset (`Lab-PC-14`, `10.20.4.14`, `high` criticality), priority score breakdown, separated **Rule & Signature Evidence** (Suricata SID `2001219` / `2003068`), **ML Model Evidence** (`tree_path_attribution` + separately labeled **Threshold Checks (Heuristics Only)** + Model Confidence displayed separately from Incident Severity), **Zeek Context (Read-Only)** (`conn.log` / `dns.log`), and the **Read-Only AI Incident Brief** with clickable `[event:ID]` timeline citations.
   - **Simulated Containment**: In the Simulated Containment panel, propose/approve/release a simulated quarantine or host isolation (`SIMULATED_ONLY`, full audit record with actor, timestamp, and reason).
   - **Dismissible Benign Alert (`Lab-PC-02`)**: Click **Dismiss** on the `Lab-PC-02` APT package-manager policy alert and enter a dismissal reason (e.g., `"Authorized apt mirror check"`).
5. Open **Replay & Benchmarks** (`/replay`):
   - Replay `college_lab` at different speeds (`Start`, `Pause`, `Resume`, `Speed`, `Reset`) and verify original timestamps (`2026-06-15T09:...`) are preserved deterministically.
   - Select `hybrid_eval_campus`, choose a Fusion Policy (`union`, `corroborated_or_high_conf`, `weighted_score`), and click **Run 3-Mode Benchmark** to compare **Suricata Only**, **ML Only**, and **Hybrid**, including incident precision/recall, false alerts per monitored hour, TTD over detected incidents, missed incidents (`EVAL-GT-04`), and examples of incidents caught by both, Suricata only, ML only, and neither.
   - Use **Preview Threshold on Saved Eval Set (Local)** to test threshold changes without modifying live config.
6. Open **Detector Health** (`/health`) to inspect model versions, latency, missing feature rates, failed predictions, feature distribution drift vs reference window, and incomplete-evidence warnings.

---

## Supported import formats

- **Suricata EVE JSON (`POST /api/import/suricata`)**: Accepts JSON arrays or JSONL (`eve.json`). Normalizes timestamps to UTC ISO-8601, deduplicates repeated imports via deterministic SHA-256 `event_uid`, preserves missing fields explicitly in `missing_fields`, reports line-level parse errors without dropping valid lines, and isolates by `stream_mode` (`live`, `replay`, `demo`).
- **Zeek Context Logs (`POST /api/import/zeek`, read-only)**: Supports `conn.log` and `dns.log` in both JSON lines and Zeek ASCII TSV (`#separator`, `#fields`, `#unset_field -`). Stored as read-only investigation context (`is_attack=false`) and correlated into matching active incidents.

---

## Benchmark and training methodology

`train_ensemble.py` looks for `backend/data/CICIDS2017.csv` first and falls back to `backend/data/CSE-CIC-IDS2018.csv`. It writes `ensemble_v2_bundle.joblib` and `ensemble_v2_metadata.json` under `backend/models/`. Restart the backend after training so it loads the artifacts.

- **Leakage Prevention (`preprocess_ids2018.py`, `train_ensemble.py`):** Datasets are split into Train / Validation / Holdout (by scenario/capture group or chronological order where present, otherwise ordered capture blocks) **before** fitting `RobustScaler`, `StandardScaler`, or `SMOTE`. Thresholds are tuned strictly on the validation split and evaluated once on the untouched holdout split. Ground-truth labels (`ground_truth_label`) are never exposed to online inference (`ml_detector.predict`) and are stored separately from `AnalystFeedback`.
- **Fail-Closed Inference:** Missing or non-finite required flow features return HTTP `422` (`invalid_input`) and unavailable models return HTTP `503` (`unavailable`), never falling back to a `BENIGN` prediction.
- **Incident Matching & Metrics:** Alerts in each benchmark mode (`suricata_only`, `ml_only`, `hybrid`) are grouped identically by target IP / flow ID within `correlation_window_sec` (default `300s`). Time to Detect (TTD) is measured from labeled onset to first matching alert strictly across detected incidents, while missed incidents are reported separately.
- **Synthetic Limitations:** The included CSV training datasets and `scenarios.json` / `saved_eval_set.json` captures are synthetic fixtures (`is_synthetic_demo=true`) with small per-class incident support; results demonstrate pipeline behavior and should be re-evaluated on site-specific PCAPs before operational tuning.

---

## Repository layout

| Path | Contents |
| --- | --- |
| [`backend/`](backend/) | API, detection, ingestion, incident correlation, and response |
| [`backend/fixtures/`](backend/fixtures/) | Replay scenarios and saved evaluation data |
| [`backend/tests/`](backend/tests/) | Regression tests organized by implementation phase |
| [`frontend/app/`](frontend/app/) | Next.js routes and layouts |
| [`frontend/components/`](frontend/components/) | Dashboard panels, charts, and response components |
| [`docker-compose.yml`](docker-compose.yml) | Local backend and frontend containers |

## Verification commands

```powershell
# Run backend tests from the repository root.
.\.venv\Scripts\python.exe -m pip install pytest
.\.venv\Scripts\python.exe -m pytest backend/tests -q

# Frontend TypeScript, ESLint, and production build
cd frontend
npx tsc --noEmit
npm run lint
npm run build
```

## Further reading

- [Run guide](RUN_GUIDE.md) for the original simulator and capture walkthrough.
- [Technical deep dive](CYBERSHIELD_DEEP_DIVE.md) for the original flow extraction, DPI, forecasting, and dashboard design.
- [ML upgrade notes](README_ML_UPGRADE.md) for earlier ensemble design and training details.
