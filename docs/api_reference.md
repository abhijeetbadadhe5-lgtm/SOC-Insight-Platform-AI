# SOC Insight AI — API Reference

Base URL: `http://localhost:8000`
Interactive docs: `/api/docs` (Swagger) and `/api/redoc` (ReDoc)
All endpoints below are prefixed with `/api/v1` unless noted otherwise.

## Authentication

All endpoints except `/`, `/api/v1/health`, `/api/v1/info`, and the login endpoints require a Bearer token:

```
Authorization: Bearer <access_token>
```

Obtain a token via login, then include it on every subsequent request. Tokens expire after 8 hours (`ACCESS_TOKEN_EXPIRE_MINUTES` in `config.py`); use the refresh endpoint to obtain a new one without re-authenticating with credentials.

---

## Health (3 endpoints)

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/` | No | App name, version, status |
| GET | `/api/v1/health` | No | DB connectivity + Groq config check |
| GET | `/api/v1/info` | No | Supported formats, report types, roles |

---

## Authentication (13 endpoints)

| Method | Path | Auth | Permission | Description |
|---|---|---|---|---|
| POST | `/api/v1/auth/login` | No | — | OAuth2 form login, returns access + refresh token |
| POST | `/api/v1/auth/login/json` | No | — | JSON-body login (same result as above) |
| POST | `/api/v1/auth/refresh` | No | — | Exchange refresh token for new access token |
| GET | `/api/v1/auth/me` | Yes | — | Current user's profile |
| PUT | `/api/v1/auth/me` | Yes | — | Update own profile (email, name, department, avatar) |
| POST | `/api/v1/auth/register` | Yes | `manage_users` | Create a new user account |
| POST | `/api/v1/auth/change-password` | Yes | — | Change own password |
| GET | `/api/v1/auth/users` | Yes | `manage_users` | List/filter users |
| PUT | `/api/v1/auth/users/{user_id}/toggle-status` | Yes | `manage_users` | Activate/deactivate a user |
| PUT | `/api/v1/auth/users/{user_id}/unlock` | Yes | `manage_users` | Clear lockout on a user |
| PUT | `/api/v1/auth/users/{user_id}/role` | Yes | `manage_users` | Change a user's role |
| GET | `/api/v1/auth/roles` | Yes | — | List all roles and their permissions |
| POST | `/api/v1/auth/logout` | Yes | — | Logout (client should discard tokens) |

**Login request (form-encoded, `POST /api/v1/auth/login`):**
```
username=admin&password=SecurePass123
```

**Login response:**
```json
{
  "access_token": "eyJhbGciOi...",
  "refresh_token": "eyJhbGciOi...",
  "token_type": "bearer",
  "expires_in": 28800,
  "user": {
    "id": 1, "username": "admin", "role": "admin",
    "permissions": ["view_dashboard", "manage_users", "..."]
  }
}
```

---

## File Upload & Ingestion (6 endpoints)

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/api/v1/upload/` | `upload_files` | Upload a single security log file |
| POST | `/api/v1/upload/batch` | `upload_files` | Upload up to 10 files at once |
| GET | `/api/v1/upload/{upload_id}/status` | — | Check parsing/ingestion status |
| GET | `/api/v1/upload/history` | — | List previous uploads |
| DELETE | `/api/v1/upload/{upload_id}` | `manage_incidents` | Delete an upload (optionally cascade incidents) |
| GET | `/api/v1/upload/supported-formats` | — | List accepted file types and sources |

**Upload request:** `multipart/form-data` with field `file`. Supported extensions: `.csv`, `.json`, `.xlsx`, `.xls`, `.log`, `.txt` (max 50MB).

**Upload response (202 Accepted):**
```json
{
  "success": true,
  "upload_id": "a1b2c3d4-...",
  "filename": "wazuh_alerts.json",
  "status": "queued",
  "check_status_url": "/api/v1/upload/a1b2c3d4-.../status"
}
```

Processing happens asynchronously; poll the status URL until `status` is `completed` or `failed`.

---

## Dashboard & KPIs (10 endpoints)

All accept optional `date_from` / `date_to` query params (ISO format `YYYY-MM-DD`); default window is 90 days.

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/dashboard/summary` | Full KPI snapshot: counts, MTTD/MTTR, posture score, maturity |
| GET | `/api/v1/dashboard/severity-distribution` | Severity breakdown + chart-ready data |
| GET | `/api/v1/dashboard/monthly-trends?months=N` | Monthly incident volume by severity |
| GET | `/api/v1/dashboard/attack-categories?top_n=N` | Top attack categories by volume |
| GET | `/api/v1/dashboard/analyst-workload` | Per-analyst assigned/resolved/efficiency |
| GET | `/api/v1/dashboard/heatmap?months=N` | Day-of-week × hour incident density matrix |
| GET | `/api/v1/dashboard/mitre-coverage` | MITRE tactic/technique coverage of detected incidents |
| GET | `/api/v1/dashboard/recent-incidents?limit=N&severity=X` | Latest incidents, optionally severity-filtered |
| GET | `/api/v1/dashboard/performance-scores` | Posture/maturity/IR-effectiveness scores + letter grade |
| GET | `/api/v1/dashboard/source-tools` | Incident volume by ingesting tool (Wazuh/Splunk/etc.) |

---

## Incident Management (12 endpoints)

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/api/v1/incidents/` | `view_incidents` | List/filter/search/paginate incidents |
| POST | `/api/v1/incidents/` | `manage_incidents` | Create an incident manually |
| GET | `/api/v1/incidents/{incident_id}` | `view_incidents` | Get a single incident |
| PUT | `/api/v1/incidents/{incident_id}` | `manage_incidents` | Update any incident field |
| DELETE | `/api/v1/incidents/{incident_id}` | `manage_incidents` | Delete an incident |
| POST | `/api/v1/incidents/bulk-update` | `manage_incidents` | Bulk status/analyst/tag update (up to 100 IDs) |
| POST | `/api/v1/incidents/{incident_id}/escalate` | `manage_incidents` | Mark escalated, set `escalated_to` |
| POST | `/api/v1/incidents/{incident_id}/close` | `manage_incidents` | Close with notes, root cause, lessons learned |
| POST | `/api/v1/incidents/{incident_id}/mark-false-positive` | `manage_incidents` | Flag as false positive |
| GET | `/api/v1/incidents/{incident_id}/timeline` | `view_incidents` | Lifecycle event timeline |
| GET | `/api/v1/incidents/categories/list` | — | Valid attack category values |
| GET | `/api/v1/incidents/statuses/list` | — | Valid status values |

**List query params:** `severity`, `status`, `attack_category` (repeatable), `assigned_analyst`, `false_positive`, `mitre_tactic`, `mitre_technique_id`, `source_tool`, `upload_id`, `date_from`, `date_to`, `search`, `skip`, `limit` (max 500), `sort_by`, `sort_order`.

---

## SOC Analytics (8 endpoints)

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/analytics/false-positive-rate` | FP/TP rate overall + by attack category |
| GET | `/api/v1/analytics/detection-efficiency` | Detection rate, MTTD avg/median/p95 |
| GET | `/api/v1/analytics/response-efficiency` | Closure rate, MTTR avg/median/p95 |
| GET | `/api/v1/analytics/incident-closure-rate` | Open/in-progress/resolved/closed breakdown |
| GET | `/api/v1/analytics/trend-forecast?metric=X&forecast_months=N` | Linear-regression forecast for a chosen metric |
| GET | `/api/v1/analytics/root-cause-summary` | Aggregated root cause frequency |
| GET | `/api/v1/analytics/compliance-mapping?frameworks=X` | Coverage % per compliance framework |
| GET | `/api/v1/analytics/risk-assessment` | 0–10 risk score with contributing factors |

---

## Report Generation (11 endpoints)

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/api/v1/reports/generate` | `generate_reports` | Queue a report for background generation |
| GET | `/api/v1/reports/` | `view_reports` | List previously generated reports |
| GET | `/api/v1/reports/{report_id}` | `view_reports` | Get report metadata + computed metrics |
| GET | `/api/v1/reports/{report_id}/download` | `view_reports` | Download the generated file |
| DELETE | `/api/v1/reports/{report_id}` | `generate_reports` | Delete a report and its file |
| GET | `/api/v1/reports/types/list` | — | List the 5 report types and 3 formats |
| POST | `/api/v1/reports/schedules` | `schedule_reports` | Create a recurring report schedule |
| GET | `/api/v1/reports/schedules/list` | `schedule_reports` | List schedules |
| PUT | `/api/v1/reports/schedules/{schedule_id}` | `schedule_reports` | Update a schedule |
| DELETE | `/api/v1/reports/schedules/{schedule_id}` | `schedule_reports` | Delete a schedule |
| POST | `/api/v1/reports/schedules/{schedule_id}/run-now` | `schedule_reports` | Trigger a scheduled report immediately |

**Generate request:**
```json
{
  "report_type": "quarterly_ir",
  "report_format": "pdf",
  "period_type": "quarterly",
  "include_charts": true,
  "include_executive_summary": true,
  "include_recommendations": true,
  "include_compliance": true
}
```

`report_type` must be one of: `quarterly_ir`, `halfyearly_soc`, `executive_security`, `risk_assessment`, `management_dashboard`.
`report_format` must be one of: `pdf`, `docx`, `excel`.

---

## AI Insights & NL Query (9 endpoints)

| Method | Path | Permission | Description |
|---|---|---|---|
| POST | `/api/v1/ai/query` | `query_ai` | Natural language question → answer + data |
| POST | `/api/v1/ai/executive-summary` | `view_ai_insights` | AI-generated executive summary |
| POST | `/api/v1/ai/threat-intelligence` | `view_ai_insights` | Threat landscape narrative + MITRE insights |
| POST | `/api/v1/ai/remediation` | `view_ai_insights` | Prioritized remediation recommendations |
| POST | `/api/v1/ai/maturity-assessment` | `view_ai_insights` | 6-dimension SOC maturity scoring |
| POST | `/api/v1/ai/risk-score` | `view_ai_insights` | Weighted risk score with narrative |
| POST | `/api/v1/ai/incident-narrative` | `view_ai_insights` | Per-incident narrative + timeline + root cause |
| POST | `/api/v1/ai/compliance-mapping` | `view_ai_insights` | Map incidents to NIST/ISO27001/CIS controls |
| GET | `/api/v1/ai/suggested-queries` | — | Example natural language queries |

**NL query request:**
```json
{ "query": "What is our detection efficiency?" }
```

**NL query response:**
```json
{
  "query": "What is our detection efficiency?",
  "intent": "detection_efficiency",
  "answer": "Your current detection efficiency is 87.3%, based on 412 total incidents with 52 false positives...",
  "data": { "detection_rate": 87.3, "total_incidents": 412 },
  "suggestions": ["What is our response efficiency?", "..."]
}
```

---

## Data Export (6 endpoints)

| Method | Path | Permission | Description |
|---|---|---|---|
| GET | `/api/v1/export/incidents/csv` | `export_data` | Stream incidents as CSV |
| GET | `/api/v1/export/incidents/json` | `export_data` | Stream incidents as JSON |
| GET | `/api/v1/export/incidents/excel` | `export_data` | Stream incidents as styled Excel |
| GET | `/api/v1/export/alerts/csv` | `export_data` | Stream alerts as CSV |
| GET | `/api/v1/export/dashboard-summary/pdf` | `export_data` | One-off PDF summary of current dashboard |
| GET | `/api/v1/export/formats/list` | — | List supported export formats |

All export endpoints accept `date_from`, `date_to`, and (where applicable) `severity` / `status` filter query params.

---

## Error Response Format

All errors follow a consistent shape:

```json
{
  "success": false,
  "error": "Human-readable message",
  "path": "/api/v1/incidents/INC-9999"
}
```

Validation errors (422) additionally include a `validation_errors` array with `field`, `message`, and `type` per failed field.

## Standard HTTP Status Codes Used

| Code | Meaning |
|---|---|
| 200 | Success |
| 201 | Resource created |
| 202 | Accepted (background processing queued) |
| 400 | Bad request / business rule violation |
| 401 | Missing or invalid authentication |
| 403 | Authenticated but lacking required permission |
| 404 | Resource not found |
| 409 | Conflict (duplicate resource) |
| 413 | File too large |
| 422 | Validation error |
| 429 | Rate limit exceeded |
| 500 | Internal server error |
| 503 | Database or AI service temporarily unavailable |