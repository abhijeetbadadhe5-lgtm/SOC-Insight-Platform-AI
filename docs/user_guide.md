# SOC Insight AI — User Guide

This guide is for SOC Analysts, Security Engineers, Blue Team members, Incident Responders, and SOC Managers using the platform day to day.

## 1. Logging In

Navigate to the platform URL and sign in with the username and password provided by your administrator. If you don't have an account, ask your SOC Manager or Administrator to create one for you — self-registration is not available by design, to keep access controlled.

If you enter the wrong password 5 times, your account will be temporarily locked. Contact your administrator to unlock it.

## 2. Understanding Your Role

Your assigned role determines what you can see and do:

| Role | Can do |
|---|---|
| **Viewer** | View dashboards, incidents, analytics, reports (read-only) |
| **SOC Analyst** | Everything above, plus upload files, manage incidents, query AI, view MITRE mapping |
| **Incident Responder** | View dashboards/incidents/analytics/reports, manage incidents, view AI insights and MITRE mapping |
| **Security Engineer** | Everything an Analyst can do, plus generate reports and export data |
| **SOC Manager** | Everything a Security Engineer can do, plus schedule recurring reports |
| **Administrator** | Full access, including user management and system settings |

If a button or page appears unavailable, it's likely outside your role's permissions — ask your manager if you believe you need elevated access.

## 3. Uploading Security Data

Go to the **Upload** page. You can upload:

- **CSV** — generic SIEM exports, any tool
- **JSON** — Wazuh alerts, Elasticsearch/ELK exports, generic JSON logs
- **Excel (.xlsx/.xls)** — manually tracked incidents, vulnerability scan exports
- **.log / .txt** — raw syslog, CEF-formatted logs (ArcSight-style), Splunk exports

The platform automatically detects the format and routes it to the right parser — you don't need to tell it which tool the data came from, though naming your file with the tool name (e.g., `wazuh_export.json`) helps it choose more precisely when the format is ambiguous.

After uploading, the file is processed in the background. You'll see a status of `queued` → `processing` → `completed` (or `failed` with an error message if something went wrong). Processing extracts individual incidents and adds them to your incident database — you can track exactly how many were extracted vs. skipped.

**Tip:** If a lot of rows get skipped, check that your file has at minimum a timestamp/date column and a severity or status column — these drive most of the parsing logic.

## 4. The Dashboard

The main Dashboard gives you an at-a-glance view of SOC health:

- **Incident counts** by severity (Critical/High/Medium/Low/Info) and status (Open/In Progress/Resolved/Closed)
- **Key metrics**: MTTD (Mean Time to Detect), MTTR (Mean Time to Respond), false positive rate, closure rate, detection rate — each shown against its target with an on-target/needs-improvement indicator
- **Security Posture Score** (0–100) and your current **SOC Maturity Level** (Initial → Developing → Defined → Managed → Optimizing)
- **Monthly trend chart** showing incident volume over time
- **Top attack categories** for the selected period
- **Analyst workload** — who's handling what, and how efficiently
- **Heatmap** — when incidents tend to occur (day of week × hour), useful for staffing decisions
- **MITRE ATT&CK coverage** — which tactics and techniques have been observed

Use the date range filter at the top to narrow the view to a specific period (last 7 days, last quarter, custom range, etc.).

## 5. Working with Incidents

The **Incidents** page lists all ingested and manually created incidents. You can:

- **Search and filter** by severity, status, attack category, assigned analyst, MITRE tactic, source tool, and more
- **Click into any incident** to see full details and its lifecycle timeline (detected → responded → contained → resolved → closed)
- **Update status, assign an analyst, or add notes** directly
- **Mark as false positive** if investigation determines it's not a real threat
- **Escalate** to another team or analyst
- **Close** an incident with closure notes, root cause, and lessons learned — this data feeds directly into your reports
- **Bulk-update** multiple incidents at once (e.g., reassign 20 incidents to a new analyst in one action)

## 6. Asking Questions in Plain English

The **AI Insights** page includes a natural language query box. You can type questions like:

- *"Generate a 6-month SOC report"*
- *"Show malware incidents"*
- *"What is our detection efficiency?"*
- *"Provide recommendations to reduce false positives"*
- *"Show me critical incidents that are still open"*
- *"What is our current SOC maturity score?"*
- *"Which analyst has the highest resolution rate?"*

The system recognizes the intent behind your question and returns a direct, data-backed answer along with related follow-up suggestions. If a Groq API key is configured, answers are written by an LLM; otherwise, you still get accurate, rule-based answers from your real data — the experience doesn't break either way.

## 7. AI-Generated Insights

Beyond the chat-style query, dedicated insight types are available:

- **Executive Summary** — a written summary suitable for leadership, with key metrics and risk level
- **Threat Intelligence** — observed threat landscape, emerging threats, and recommended threat hunts
- **Remediation Recommendations** — prioritized quick wins, critical actions, and long-term improvements, each mapped to compliance frameworks
- **SOC Maturity Assessment** — scores across 6 capability dimensions (Detection, Response, Threat Intel, Process, Tooling, Reporting) with specific improvement actions for each
- **Risk Score** — a 0–10 organizational risk score with the contributing factors and what to prioritize
- **Incident Narrative** — a written account of any single incident, including timeline, root cause, and prevention steps
- **Compliance Mapping** — how your incidents map to NIST CSF, ISO 27001, CIS Controls, SOC 2, or PCI DSS controls, with identified gaps

## 8. Generating Reports

Go to the **Reports** page to generate one of five report types:

| Report Type | Typical Period | Best For |
|---|---|---|
| Quarterly Incident Response Report | 3 months | Operational review |
| Half-Yearly SOC Efficacy Report | 6 months | Analyst performance, category trends |
| Executive Security Report | Custom | Leadership briefings |
| Risk Assessment Report | Custom | Risk-focused stakeholders |
| Management Dashboard Report | Custom | Team workload, SLA compliance |

Choose your output format — **PDF**, **Word (DOCX)**, or **Excel** — and optionally toggle charts, executive summary, MITRE mapping, compliance section, and recommendations on or off.

Report generation runs in the background; you'll see a status of `generating` then `completed`. Once complete, download it directly from the Reports list. Generated reports remember their full computed metrics, so you can revisit them later without regenerating.

### Scheduling Recurring Reports

If you have scheduling permission (SOC Manager and above), you can set up a report to generate automatically — daily, weekly, monthly, quarterly, or half-yearly — and optionally email it to a distribution list when it completes.

## 9. Exporting Raw Data

If you need raw incident or alert data for use outside the platform (spreadsheets, other tools, ad hoc analysis), use the **Export** options to download:

- Incidents as CSV, JSON, or styled Excel
- Alerts as CSV
- A one-off PDF dashboard summary

All exports respect your selected date range and any active filters.

## 10. Understanding Your Scores

- **Security Posture Score (0–100):** A composite of detection rate, MTTD, MTTR, false positive rate, and closure rate. Higher is better.
- **SOC Maturity Level:** Derived from the posture score — Initial (0–20), Developing (21–40), Defined (41–60), Managed (61–80), Optimizing (81–100).
- **Incident Response Effectiveness:** Weighs closure rate, response speed, and detection accuracy together.
- **Letter Grade (A–F):** A simplified view of the posture score for quick executive communication.

These scores update automatically as new incidents are ingested and existing ones are resolved — there's nothing to manually recalculate.

## 11. Getting Help

If something looks wrong with the data (e.g., incidents missing after an upload, incorrect severity), check the upload's status page first — it shows exactly how many rows were extracted vs. skipped, and any error message. If the issue persists, contact your system administrator with the `upload_id` so they can investigate the parsing logs.