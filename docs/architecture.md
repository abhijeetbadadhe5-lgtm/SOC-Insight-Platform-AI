# SOC Insight AI — System Architecture

## Overview

SOC Insight AI is a layered, Python-based enterprise SOC analytics platform. It ingests raw security event data from SIEM/EDR/log sources, normalizes it into a unified schema, computes SOC performance metrics, generates AI-assisted insights, and produces formatted reports — all served through a FastAPI backend with a Streamlit frontend.

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Streamlit Frontend                       │
│   (Dark cybersecurity dashboard, charts, NL query, reports)  │
└───────────────────────────┬───────────────────────────────────┘
                             │ HTTP / REST (JWT Bearer Auth)
┌───────────────────────────▼───────────────────────────────────┐
│                       FastAPI Backend                        │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────────┐ │
│  │   auth   │ │  upload  │ │dashboard │ │   incidents      │ │
│  └──────────┘ └──────────┘ └──────────┘ └──────────────────┘ │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────────┐ │
│  │analytics │ │ ai_query │ │ reports  │ │     export       │ │
│  └──────────┘ └──────────┘ └──────────┘ └──────────────────┘ │
└───────────────────────────┬───────────────────────────────────┘
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                     │
┌───────▼────────┐  ┌────────▼─────────┐  ┌────────▼─────────┐
│   Services      │  │     Services     │  │     Services     │
│   ingestion/    │  │     analytics/   │  │       ai/         │
│  (8 parsers +   │  │  (7 metric/      │  │  (9 Groq-backed   │
│   normalizer)   │  │   scoring engines)│  │   generators)     │
└───────┬────────┘  └────────┬─────────┘  └────────┬─────────┘
        │                    │                     │
┌───────▼────────┐  ┌────────▼─────────┐  ┌────────▼─────────┐
│   Services      │  │     Services     │  │                  │
│    mitre/       │  │     reports/     │  │                  │
│ (ATT&CK mapping)│  │ (PDF/DOCX/XLSX   │  │                  │
│                 │  │  generators)     │  │                  │
└───────┬────────┘  └────────┬─────────┘  └──────────────────┘
        │                    │
        └────────────────────┼─────────────────────┐
                              │                      │
                    ┌─────────▼─────────┐  ┌─────────▼─────────┐
                    │   SQLAlchemy ORM   │  │   Local Storage    │
                    │  (11 model tables) │  │  (uploads/reports/  │
                    │                    │  │   exports/mitre)    │
                    └─────────┬─────────┘  └────────────────────┘
                              │
                    ┌─────────▼─────────┐
                    │  SQLite / Postgres │
                    │  (soc_insight.db)  │
                    └────────────────────┘
```

## Layer Breakdown

### 1. API Layer (`app/api/`)

FastAPI routers, one file per domain. Every endpoint depends on `get_current_user` for JWT authentication and `require_permission(...)` for role-based access control. Routers are registered in `app/main.py` under `/api/v1/<domain>`.

| Router | Prefix | Responsibility |
|---|---|---|
| `auth.py` | `/api/v1/auth` | Login, JWT issuance/refresh, user/role management |
| `upload.py` | `/api/v1/upload` | File intake, background parsing, ingestion status |
| `dashboard.py` | `/api/v1/dashboard` | Pre-aggregated KPIs, charts, heatmaps for the UI |
| `incidents.py` | `/api/v1/incidents` | Incident CRUD, bulk ops, lifecycle actions |
| `analytics.py` | `/api/v1/analytics` | Deeper metrics — FP/TP rate, efficiency, forecasting |
| `reports.py` | `/api/v1/reports` | Report generation (background tasks) and scheduling |
| `ai_query.py` | `/api/v1/ai` | Natural language queries and all AI-generated insights |
| `export.py` | `/api/v1/export` | Raw data export (CSV/JSON/Excel/PDF) |

### 2. Service Layer (`app/services/`)

All business logic lives here, independent of HTTP concerns, so it's directly unit-testable.

**`ingestion/`** — Format-specific parsers (CSV, JSON, Excel, Wazuh, Elastic, Splunk, Syslog/CEF) that each implement `BaseParser.parse(file_path) -> List[Dict]`, followed by `Normalizer.normalize()` which produces a single unified incident schema (severity/status normalization, IP validation, MITRE ID format enforcement, MTTD/MTTR auto-calculation).

**`analytics/`** — Seven focused calculation engines: `metrics_engine` (MTTD/MTTR/SLA), `severity_analyzer`, `trend_analyzer` (linear regression forecasting), `analyst_performance` (leaderboards, efficiency scoring), `attack_categorizer`, `false_positive_engine` (alert fatigue index), `posture_scorer` (the 100-point Security Posture Score formula).

**`ai/`** — Nine generators wrapping `groq_client.py`. Every generator implements a rule-based fallback so the platform functions fully even without a Groq API key configured; `GroqClient.is_configured()` gates whether the LLM path is attempted.

**`mitre/`** — Offline MITRE ATT&CK Enterprise reference (73 techniques, 14 tactics) with `technique_lookup`, `tactic_categorizer` (kill-chain progression analysis), and `attack_mapper` (3-tier technique inference: existing tag → keyword match → category default).

**`reports/`** — Three format generators (`pdf_generator` via ReportLab, `docx_generator` via python-docx, `excel_generator` via openpyxl) plus five report-type data builders (quarterly, half-yearly, executive, risk assessment, management dashboard) that shape raw incidents into report-ready aggregates.

### 3. Data Layer (`app/models/`, `app/database/`)

SQLAlchemy ORM models map 1:1 to 11 tables: `users`, `incidents`, `alerts`, `file_uploads`, `reports`, `report_schedules`, `analyst_metrics`, `soc_metrics_snapshots`, `threat_indicators`, `threat_campaigns`, `audit_logs`. `app/database/session.py` provides the `get_db()` FastAPI dependency; `app/database/base.py` holds the declarative `Base`.

### 4. Validation Layer (`app/schemas/`)

Pydantic v2 models for every request/response shape, separate from ORM models so API contracts can evolve independently of the database schema.

### 5. Core (`app/core/`)

Cross-cutting concerns: `security.py` (bcrypt hashing, JWT issuance/verification), `dependencies.py` (`get_current_user`, `require_permission`, RBAC enforcement), `exceptions.py` (typed exception hierarchy + handlers registered once in `main.py`).

## Request Lifecycle

1. Client sends request with `Authorization: Bearer <jwt>` header.
2. `get_current_user` dependency decodes the JWT, loads the `User` row, checks `is_active`/`is_locked`.
3. `require_permission("...")` checks the user's role against `ROLE_PERMISSIONS` in `config.py`.
4. Route handler executes business logic, typically delegating to a service-layer class.
5. Response is serialized through a Pydantic schema (or returned as a `StreamingResponse`/`FileResponse` for exports).

## File Upload & Ingestion Pipeline

1. `POST /api/v1/upload/` saves the raw file to `data/uploads/<uuid>.<ext>` and creates a `FileUpload` row (`status=queued`).
2. A `BackgroundTasks` job (`process_file_background`) selects a parser based on file extension + filename heuristics (e.g., "wazuh" in filename → `WazuhParser`).
3. The parser extracts raw dicts; `Normalizer.normalize()` cleans, validates, and computes derived fields.
4. Each normalized record becomes an `Incident` row; `FileUpload.status` transitions to `completed` or `failed`.
5. Client polls `GET /api/v1/upload/{upload_id}/status` for progress.

## Report Generation Pipeline

1. `POST /api/v1/reports/generate` creates a `Report` row (`status=generating`) and queues a background task.
2. The background task queries incidents in the requested period, computes the full metrics block (MTTD/MTTR/closure/FP rate/posture score), and routes to the chosen format generator.
3. Each generator builds a complete document (cover page, KPI table, charts, incident table, AI narrative sections) and saves it under `data/reports/`.
4. `Report` row is updated with `file_path`, `file_size`, and all computed metrics for later reference without regenerating.
5. Client downloads via `GET /api/v1/reports/{report_id}/download`.

## AI Integration Model

Every AI service class (`ExecutiveSummaryGenerator`, `ThreatIntelligenceGenerator`, etc.) follows the same pattern: attempt a Groq LLM call via `GroqClient`, and if the API key is unset or the call fails, fall back to deterministic rule-based generation using the same input data. This guarantees the platform never blocks on AI availability — every report and insight is always generated, with or without an LLM.

## Authentication & Authorization

- Passwords hashed with bcrypt (`passlib`), 12 rounds.
- JWT access tokens (default 8-hour expiry) + refresh tokens (7-day expiry), each carrying a unique `jti` nonce.
- Six roles (`admin`, `soc_manager`, `security_engineer`, `soc_analyst`, `incident_responder`, `viewer`), each mapped to an explicit permission list in `app/config.py::ROLE_PERMISSIONS` — there is no implicit privilege escalation; every protected route declares its required permission explicitly via `Depends(require_permission("..."))`.
- Account lockout after 5 consecutive failed login attempts.

## Technology Stack Summary

| Concern | Technology |
|---|---|
| API framework | FastAPI 0.111 + Uvicorn |
| ORM | SQLAlchemy 2.0 |
| Database | SQLite (default) / PostgreSQL-compatible |
| Validation | Pydantic v2 |
| Auth | python-jose (JWT) + passlib/bcrypt |
| AI | Groq API (LLaMA 3) |
| PDF generation | ReportLab |
| DOCX generation | python-docx |
| Excel generation | openpyxl |
| Frontend | Streamlit |
| Charts | Plotly / Matplotlib |