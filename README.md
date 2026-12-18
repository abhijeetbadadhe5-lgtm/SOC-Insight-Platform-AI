<div align="center">

# 🛡️ SOC Insight AI

### A local Security Operations Center workspace for log ingestion, incident triage, and reporting

**Import SIEM data · Investigate incidents · Track SOC metrics · Generate reports**

![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite&logoColor=white)
![Status](https://img.shields.io/badge/Status-Local%20Demo-orange)

[Overview](#overview) · [Features](#key-features) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Setup](#getting-started) · [API](#api-reference)

</div>

## Overview

**SOC Insight AI** brings security event ingestion, incident review, and SOC reporting into one browser workspace. Import an export from a SIEM or use the supplied synthetic data generator to try the workflow on a local SQLite database.

## Key features

| Capability | What the platform provides |
| --- | --- |
| SIEM ingestion | Upload Wazuh, Splunk, Elastic, CSV, JSON, and Excel data for parsing and normalization. |
| Incident triage | Filter by severity or status, inspect event details, and update the investigation state. |
| SOC metrics | Review severity distribution, incident trends, false positives, MTTD, and MTTR. |
| MITRE ATT&CK | Review tactic and technique mappings associated with incidents. |
| Reports and exports | Generate reports and export incident data from the analyst workspace. |
| Access control | Use JWT-based sign-in and role-based permissions. |
| Optional AI insights | Configure Groq to use model-powered analysis and natural-language queries. |

## Screenshots

Captured from the running project with synthetic SOC data.

### SOC dashboard

![SOC Insight AI dashboard with incident KPIs, a severity breakdown, and an incident trend chart](docs/screenshots/dashboard.jpg)

| Incident queue | SOC analytics |
| :---: | :---: |
| ![Incident list with severity and status columns](docs/screenshots/incidents.jpg) | ![Analytics showing severity and false-positive trends](docs/screenshots/analytics.jpg) |

<details>
<summary>Sign-in page</summary>

![SOC Insight AI sign-in page](docs/screenshots/sign-in.jpg)

</details>

## Architecture

```mermaid
flowchart TD
    Logs["SIEM exports and sample data"] --> Ingest["FastAPI ingestion and normalization"]
    Ingest --> DB[("SQLite")]
    UI["Streamlit analyst workspace"] --> API["FastAPI dashboard and incident APIs"]
    API --> DB
    API -.-> Groq["Optional Groq analysis"]
```

## Technology stack

| Layer | Technology |
| --- | --- |
| Frontend | Streamlit, Plotly |
| Backend | FastAPI, Uvicorn, Pydantic |
| Persistence | SQLAlchemy, SQLite |
| Ingestion and reporting | pandas, openpyxl, ReportLab, python-docx |
| Optional AI provider | Groq |

## Repository structure

| Path | Purpose |
| --- | --- |
| [app/](app/) | API, database models, and SOC services |
| [frontend/](frontend/) | Streamlit pages and reusable components |
| [agent/](agent/) | Local log collection and telemetry forwarding |
| [scripts/](scripts/) | Administrator setup and sample-data generation |
| [docs/](docs/) | Project documentation and screenshots |
| [tests/](tests/) | Existing test modules |

## Getting started

The local setup below was exercised with **Python 3.14 on Windows**. Run these commands from the repository root in PowerShell.

```powershell
git clone https://github.com/abhijeetbadadhe5-lgtm/SOC-Insight-Platform-AI.git
cd SOC-Insight-Platform-AI
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-local.txt
.\.venv\Scripts\python.exe -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(48))" | Set-Content -Encoding ascii .env
.\.venv\Scripts\python.exe -m scripts.create_admin_user
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8010
```

In a second PowerShell window, open the same repository folder and start Streamlit.

```powershell
$env:SOC_API_BASE = "http://127.0.0.1:8010/api/v1"
.\.venv\Scripts\python.exe -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
```

Open the [analyst workspace](http://127.0.0.1:8501) and sign in with the account you created. Keep both terminals running.

### Demo walkthrough

```powershell
.\.venv\Scripts\python.exe -m scripts.generate_sample_data --count 100
```

1. Open **Upload**, select `data/samples/sample_splunk_export.csv`, and choose **Splunk** as the source.
2. Click **Upload & Process**. Open **Incidents** after processing to review the imported records.
3. Open **Dashboard** and select **Last 90 Days** to see the sample trends.
4. Explore **Analytics**, **MITRE ATT&CK**, and **Reports** from the sidebar.

For optional AI features, set `GROQ_API_KEY` and a supported `GROQ_MODEL` in your local `.env` and restart the API.

## API reference

Open [Swagger UI](http://127.0.0.1:8010/api/docs) or check [API health](http://127.0.0.1:8010/api/v1/health).

**Built by [Abhijeet Badadhe](https://github.com/abhijeetbadadhe5-lgtm).**