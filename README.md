# CyberShield: Explainable Network Threat Investigation & Evaluation Platform

Defensive threat-investigation and evaluation workbench (simulated containment only, not an autonomous production firewall). Combines Suricata EVE JSON + read-only Zeek context ingestion, asset-aware incident correlation, and a leakage-free ML ensemble (`XGBoost` + `LightGBM` + `RandomForest` + `IsolationForest`) with tree-path feature attribution, fail-closed feature validation, and deterministic analyst/response audit gates that no model can override.

---

## GitHub Repository Metadata

- **Description (About):**
  `Defensive network threat investigation & evaluation platform (simulated containment only). Suricata EVE + read-only Zeek ingestion, asset-aware incident correlation, leakage-free ML ensemble with tree-path attribution, and 3-mode hybrid detection benchmarks.`
- **Topics:**
  `cybersecurity` `intrusion-detection` `network-security` `suricata` `zeek` `explainable-ai` `fastapi` `nextjs` `scikit-learn` `threat-investigation`

---

## Quickstart

```powershell
# Windows (PowerShell)
git clone https://github.com/Sujalhede/CyberShield.git
cd CyberShield\backend

# 1. Install backend dependencies & run backend test suite
python -m pip install -r requirements.txt
python -m pytest tests/ -v

# 2. (Optional) Re-train leakage-free RF baseline & Stacked Ensemble v2
python model_training.py
python train_ensemble.py

# 3. Start FastAPI backend
python -m uvicorn main:app --port 8000
```

In a second PowerShell terminal:

```powershell
cd CyberShield\frontend
npm install
npm run dev
```

Open `http://localhost:3000`, register or sign in at `/login`, and click **Seed College Lab Demo** in the top navigation bar.

```bash
# Linux / macOS
cd backend && python3 -m pip install -r requirements.txt && python3 -m pytest tests/ -v
python3 -m uvicorn main:app --port 8000
# In another shell:
cd frontend && npm install && npm run dev
```

---

## Structure

```text
cybershield/
├── README.md
├── RUN_GUIDE.md
├── CYBERSHIELD_DEEP_DIVE.md
├── docker-compose.yml
├── backend/
│   ├── main.py                       # FastAPI entrypoint, auth, /predict, /logs, /stats, /ws/stream
│   ├── auth.py                       # JWT (HS256) + bcrypt + RBAC (admin | analyst | viewer)
│   ├── database.py                   # SQLAlchemy models + idempotent SQLite schema migrations
│   ├── ml_detector.py                # Fail-closed validator, RF baseline + Stacked Ensemble v2, tree attribution, drift
│   ├── importers.py                  # Suricata EVE JSON/JSONL & read-only Zeek conn/dns (JSON/TSV) parsers
│   ├── event_pipeline.py             # Canonical schema, UTC normalization, SHA-256 deduplication, stream isolation
│   ├── correlation.py                # Asset/flow/time-window grouping, priority scoring, read-only AI brief
│   ├── replay_engine.py              # Deterministic speed-invariant historical replay (start/pause/resume/reset)
│   ├── benchmark_engine.py           # 3-mode evaluator (Suricata-only vs ML-only vs Hybrid) & fusion policies
│   ├── demo_seed.py                  # Idempotent "College Lab" scenario seeder (Lab-PC-14 & Lab-PC-02)
│   ├── xai_engine.py                 # Explicitly labeled heuristic thresholds + tree attribution formatting
│   ├── agent.py                      # Detect-only / simulated IP Jail state synced with ResponseRecord
│   ├── routes_events.py              # /api/import/suricata, /api/import/zeek, /api/events
│   ├── routes_incidents.py           # /api/assets, /api/incidents, workflow transitions, /brief
│   ├── routes_responses.py           # /api/responses/*, /api/events/{id}/feedback, /api/thresholds/*
│   ├── routes_replay_benchmark.py    # /api/replay/*, /api/benchmarks/*
│   ├── routes_health.py              # /api/detector-health, /api/demo/college-lab
│   ├── preprocess_ids2018.py         # Group/time/block Train-Val-Holdout split BEFORE scaling
│   ├── train_ensemble.py             # Leakage-free XGB + LGBM + RF + LogisticRegression + IsolationForest
│   ├── model_training.py             # Leakage-free RandomForest baseline trainer & reference stats
│   ├── evaluate_ensemble.py          # Holdout comparator across RF, XGBoost, LightGBM, Stacked Ensemble
│   ├── fixtures/
│   │   ├── scenarios.json            # Labeled `college_lab` and `hybrid_eval_campus` replay captures
│   │   └── saved_eval_set.json       # Labeled borderline & clear flow set for local threshold preview
│   └── tests/                        # Phase 2–6 integration suites + end-to-end workflow test (17 tests)
└── frontend/
    ├── app/
    │   ├── page.tsx                  # Landing page
    │   ├── login/page.tsx            # Sign In & Operative Registration (Analyst / Viewer)
    │   ├── dashboard/page.tsx        # Overview (isolated Live/Demo/Replay streams, importers, charts, IP Jail)
    │   ├── incidents/page.tsx        # Incidents Queue (filters, ownership, workflow & dismissal modal)
    │   ├── incidents/[id]/page.tsx   # Investigation Detail (timeline, Rule vs ML vs Zeek, AI brief, responses)
    │   ├── assets/page.tsx           # Asset Inventory & criticality management
    │   ├── replay/page.tsx           # Historical Replay, Threshold Preview, and 3-Mode Hybrid Benchmarks
    │   └── health/page.tsx           # Detector Health, latency, missing-feature rate, and distribution drift
    ├── components/                   # AppShell, IPJail, AttackChart, LiveLogFeed, AIInsightsPanel, etc.
    └── lib/                          # Typed API client (`api.ts`), WebSocket helper, TypeScript models (`types.ts`)
```

---

## Architecture & Safety Boundaries

```text
[Suricata EVE] ──┐
[Zeek conn/dns] ─┼─► [Event Pipeline] ──► [Correlation Engine] ──► [Incident Workspace]
[Flow / ML API] ─┘    • UTC normalize      • Asset + flow_id       • Rule vs ML evidence
   │                  • SHA-256 dedup      • Configurable window   • Tree-path attribution
   ▼                  • Stream isolation   • Priority breakdown    • Read-only AI brief
[Fail-Closed ML]        (live|replay|demo)                           │
 • Missing/NaN → 422                                                 ▼
 • Unavailable → 503                                      [Simulated Containment Gate]
 • Never defaults BENIGN                                   proposed → approved/rejected → simulated
                                                           (host firewall untouched by default)
```

| Layer | Responsibility | Verification Basis |
|---|---|---|
| Event Pipeline | Common schema, UTC normalization, SHA-256 `event_uid` deduplication, explicit `missing_fields`, stream isolation (`live` / `replay` / `demo`) | Verified by `test_phase2_pipeline.py` (5 tests) |
| Fail-Closed Inference | Validates all 11 required flow features; returns `422` (`invalid_input`) or `503` (`unavailable`), never `BENIGN` on error | Verified by `test_predict_feature_validation_and_unavailable_status` |
| Correlation & Workspace | Asset criticality priority scoring, rule vs ML vs Zeek separation, Random Forest `tree_path_attribution`, deterministic `[event:ID]` brief | Verified by `test_phase3_incidents.py` (2 tests) |
| Analyst Audit & Thresholds | `proposed → approved/rejected → simulated` responses with `idempotency_key`, separate `AnalystFeedback`, local threshold preview | Verified by `test_phase4_responses.py` (3 tests) |
| Replay & Hybrid Benchmark | Speed-invariant replay (`0.5x` vs `20.0x`), 3-mode comparison (`suricata_only`, `ml_only`, `hybrid`), fusion policies, TTD & missed incidents | Verified by `test_phase5_replay_benchmark.py` (4 tests) |
| Health & College Lab Demo | Latency, missing-feature rate, reference-window Z-shift drift, `incomplete_evidence` warnings, idempotent `college_lab` seed | Verified by `test_phase6_health_demo.py` & `test_e2e_workflow.py` (3 tests) |

---

## Seeded "College Lab" Demo Walkthrough

1. Sign in at `/login` (register with a 12+ character password as `Analyst` or `Viewer`).
2. Click **Seed College Lab Demo** in the top navigation bar (idempotent).
3. In **Overview** (`/dashboard`), select **Seeded Demo (College Lab)** to inspect demo traffic isolated from live/replay streams.
4. Open **Incidents** (`/incidents`):
   - **Grouped Incident (`Lab-PC-14`, `10.20.4.14`)**: Open `/incidents/[id]` to inspect the affected asset criticality, priority breakdown, separated **Rule & Signature Evidence** (Suricata SID `2001219` / `2003068`), **ML Model Evidence** (`tree_path_attribution` + explicitly labeled **Threshold Checks (Heuristics Only)** + Model Confidence shown separately from Incident Severity), **Zeek Context (Read-Only)** (`conn.log` / `dns.log`), and the **Read-Only AI Incident Brief** with clickable `[event:ID]` citations.
   - **Simulated Containment**: Propose/approve/release a simulated quarantine or host isolation (`SIMULATED_ONLY`, persisted with actor, timestamp, and reason).
   - **Dismissible Benign Event (`Lab-PC-02`)**: Click **Dismiss** on the `ET POLICY GNU/Linux APT` alert and enter a dismissal reason.
5. Open **Replay & Benchmarks** (`/replay`):
   - Replay `college_lab` (`Start`, `Pause`, `Resume`, `Speed`, `Reset`) with preserved original timestamps (`2026-06-15T09:...`).
   - Run **3-Mode Benchmark** on `hybrid_eval_campus` and test **Preview Threshold on Saved Eval Set (Local)** before explicitly saving threshold configuration.
6. Open **Detector Health** (`/health`) to inspect active detector status, inference latency, missing-feature rate, failed predictions, and distribution shift.

---

## Supported Import Formats

- **Suricata EVE JSON (`POST /api/import/suricata`):** Accepts JSON arrays or JSONL (`eve.json`). Normalizes timestamps (`+0000`, `Z`, ISO-8601) to UTC, deduplicates repeated imports, preserves missing fields explicitly, and reports line-level parse errors without dropping valid alerts.
- **Zeek Context Logs (`POST /api/import/zeek`, read-only):** Accepts `conn.log` and `dns.log` in JSON lines or Zeek TSV (`#separator`, `#fields`, `#unset_field -`). Stored as read-only context (`is_attack=false`) linked to matching incidents.

---

## Environment Variables

Create `backend/.env` (see [backend/.env.example](file:///c:/Users/sujal/OneDrive/Documents/main%20project/cybershield/backend/.env.example)):

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | Set `production` to enforce explicit `JWT_SECRET_KEY` |
| `JWT_SECRET_KEY` | Ephemeral in dev | Required HS256 signing secret in production |
| `DATABASE_URL` | `sqlite:///./cybershield.db` | SQLAlchemy database URL |
| `ENFORCEMENT_MODE` | `detect-only` | Keep `detect-only` for simulated containment workflow |
| `FRONTEND_URL` | `http://localhost:3000` | Allowed CORS origin |
| `AI_BRIEF_API_URL` | *(unset)* | Optional read-only AI brief provider URL (uses deterministic brief when unset) |
| `EMAIL_SENDER` / `EMAIL_PASSWORD` | *(unset)* | Optional SMTP credentials for summary alerts |

Frontend (`frontend/.env.local`):
- `NEXT_PUBLIC_API_URL=http://127.0.0.1:8000`

---

## Benchmark & Training Protocol

- **Leakage Prevention:** [preprocess_ids2018.py](file:///c:/Users/sujal/OneDrive/Documents/main%20project/cybershield/backend/preprocess_ids2018.py) and [train_ensemble.py](file:///c:/Users/sujal/OneDrive/Documents/main%20project/cybershield/backend/train_ensemble.py) split datasets into Train / Validation / Holdout (by scenario/capture group or chronological order when present, otherwise ordered blocks) **before** fitting `RobustScaler` or `SMOTE`. Decision thresholds are tuned strictly on the validation split and evaluated once on the untouched holdout split.
- **Measured Benchmark (`hybrid_eval_campus`, synthetic 1.0h fixture, `ml_threshold=0.65`, `fusion_policy=union`):**

| Mode | Incident Precision | Incident Recall | Incident F1 | False Alerts / Hr | Mean TTD (Detected Only) | Missed Incidents |
|---|---|---|---|---|---|---|
| `suricata_only` | `0.6667` | `0.5000` | `0.5714` | `1.0` | `16.0s` | `2` |
| `ml_only` / `rf_baseline_only` | `1.0000` | `0.5000` | `0.6667` | `0.0` | `7.5s` | `2` |
| `hybrid` | `0.7500` | `0.7500` | `0.7500` | `1.0` | `8.33s` | `1` (`EVAL-GT-04`) |

- **Known Limitations:** Included training CSVs and `scenarios.json` / `saved_eval_set.json` fixtures are synthetic (`is_synthetic_demo=true`) with small per-class incident counts; live `libpcap`/Npcap packet capture could not be verified on this Windows host without a pcap driver.

---

## Verification Commands

```powershell
# Backend (17 integration & E2E tests)
cd backend
python -m pytest tests/ -v

# Frontend (ESLint on upgraded files, TypeScript check, production build)
cd frontend
.\node_modules\.bin\eslint app/login/page.tsx app/dashboard/page.tsx app/assets/page.tsx app/incidents/page.tsx app/incidents/[id]/page.tsx app/replay/page.tsx app/health/page.tsx components/AppShell.tsx components/IPJail.tsx lib/api.ts lib/types.ts
.\node_modules\.bin\tsc --noEmit
npm run build
```
