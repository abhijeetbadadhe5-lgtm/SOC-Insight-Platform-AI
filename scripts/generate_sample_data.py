import sys
import json
import csv
import random
import argparse
import uuid
from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings, ATTACK_CATEGORIES, SEVERITY_LEVELS, INCIDENT_STATUSES
from app.services.mitre.technique_lookup import TechniqueLookup

SEVERITY_WEIGHTS = {"critical": 5, "high": 20, "medium": 40, "low": 25, "info": 10}
STATUS_WEIGHTS = {"open": 10, "in_progress": 15, "resolved": 50, "closed": 20, "false_positive": 5}

ANALYSTS = ["alice.chen", "bob.martinez", "carol.singh", "david.okoye", "emma.rossi", "frank.muller"]
TEAMS = ["Tier 1 SOC", "Tier 2 SOC", "Incident Response", "Threat Hunting"]

HOSTNAMES = [f"WIN-SRV-{i:02d}" for i in range(1, 20)] + [f"LNX-WEB-{i:02d}" for i in range(1, 10)] + [f"DC-{i:02d}" for i in range(1, 5)]
USERNAMES = [f"user{i}" for i in range(1, 40)] + ["admin", "svc-backup", "svc-sql", "j.smith", "m.jones"]

CATEGORY_TITLE_TEMPLATES = {
    "Malware": ["Trojan detected on {host}", "Suspicious executable quarantined on {host}", "Malware signature match on {host}"],
    "Phishing": ["Phishing email reported by {user}", "Suspicious link clicked by {user}", "Credential harvesting attempt against {user}"],
    "Ransomware": ["Mass file encryption detected on {host}", "Ransomware indicator triggered on {host}", "Suspicious encryption activity on {host}"],
    "DDoS": ["Volumetric DDoS attack against {host}", "Traffic flood detected targeting {host}"],
    "Insider Threat": ["Unusual data access pattern by {user}", "After-hours access anomaly for {user}"],
    "Data Exfiltration": ["Large outbound transfer detected from {host}", "Unusual data egress from {host}"],
    "Brute Force": ["Multiple failed login attempts for {user}", "Brute force attack against {host} RDP"],
    "SQL Injection": ["SQL injection attempt against {host}", "Malicious SQL payload detected on {host}"],
    "XSS": ["Cross-site scripting attempt on {host}", "XSS payload blocked on {host}"],
    "Privilege Escalation": ["Privilege escalation attempt on {host}", "Unauthorized admin rights granted on {host}"],
    "Lateral Movement": ["Lateral movement detected from {host}", "Suspicious SMB activity between hosts"],
    "Command & Control": ["C2 beacon detected from {host}", "Suspicious outbound connection from {host}"],
    "Zero-Day Exploit": ["Unknown exploit pattern detected on {host}", "Zero-day indicator flagged on {host}"],
    "Social Engineering": ["Social engineering attempt against {user}", "Pretexting call reported by {user}"],
    "Supply Chain Attack": ["Compromised dependency detected in build pipeline", "Suspicious third-party package flagged"],
    "Man-in-the-Middle": ["ARP spoofing detected on network segment", "SSL certificate anomaly on {host}"],
    "DNS Spoofing": ["DNS response anomaly detected", "Suspicious DNS resolution for {host}"],
    "Web Application Attack": ["Web application attack detected on {host}", "OWASP Top 10 violation flagged on {host}"],
    "Network Intrusion": ["Unauthorized network scan detected", "Port scan activity from external IP"],
    "Credential Theft": ["Credential dumping tool detected on {host}", "LSASS access anomaly on {host}"],
    "Unauthorized Access": ["Unauthorized access attempt by {user}", "Access policy violation for {user}"],
    "Other": ["Security anomaly detected on {host}", "Unclassified alert triggered on {host}"],
}

CATEGORY_MITRE_MAP = {
    "Malware": ("T1059", "Initial Access"), "Phishing": ("T1566", "Initial Access"),
    "Ransomware": ("T1486", "Impact"), "Brute Force": ("T1110", "Credential Access"),
    "Credential Theft": ("T1003", "Credential Access"), "Lateral Movement": ("T1021", "Lateral Movement"),
    "Command & Control": ("T1071", "Command and Control"), "Data Exfiltration": ("T1041", "Exfiltration"),
    "Privilege Escalation": ("T1068", "Privilege Escalation"), "Unauthorized Access": ("T1078", "Initial Access"),
}


def weighted_choice(weights: dict):
    items = list(weights.keys())
    probs = list(weights.values())
    return random.choices(items, weights=probs, k=1)[0]


def random_ip(private=True):
    if private:
        return f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}"
    return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def generate_incident(index: int, days_back_max: int = 180) -> dict:
    severity = weighted_choice(SEVERITY_WEIGHTS)
    status = weighted_choice(STATUS_WEIGHTS)
    category = random.choice(ATTACK_CATEGORIES[:-1])
    host = random.choice(HOSTNAMES)
    user = random.choice(USERNAMES)
    analyst = random.choice(ANALYSTS)

    title_template = random.choice(CATEGORY_TITLE_TEMPLATES.get(category, CATEGORY_TITLE_TEMPLATES["Other"]))
    title = title_template.format(host=host, user=user)

    days_back = random.randint(0, days_back_max)
    detected_at = datetime.utcnow() - timedelta(days=days_back, hours=random.randint(0, 23), minutes=random.randint(0, 59))

    false_positive = status == "false_positive" or (severity in ["low", "info"] and random.random() < 0.15)

    mttd_minutes = random.choices([random.randint(5, 30), random.randint(31, 120), random.randint(121, 600)], weights=[60, 30, 10])[0]
    responded_at = detected_at + timedelta(minutes=mttd_minutes)

    resolved_at = None
    if status in ["resolved", "closed"]:
        mttr_hours = random.choices([random.uniform(0.5, 4), random.uniform(4, 12), random.uniform(12, 72)], weights=[55, 30, 15])[0]
        resolved_at = detected_at + timedelta(hours=mttr_hours)

    mitre_technique_id, mitre_tactic = CATEGORY_MITRE_MAP.get(category, (None, None))

    return {
        "incident_id": f"SOC-{datetime.utcnow().year}-{index:05d}",
        "title": title,
        "description": f"{title}. Automated detection via SIEM correlation rule.",
        "severity": severity,
        "status": status,
        "attack_category": category,
        "source_ip": random_ip(private=random.random() > 0.4),
        "destination_ip": random_ip(private=True),
        "affected_host": host,
        "affected_user": user if category in ["Phishing", "Brute Force", "Insider Threat", "Social Engineering", "Unauthorized Access"] else None,
        "assigned_analyst": analyst,
        "assigned_team": random.choice(TEAMS),
        "source_tool": random.choice(["wazuh", "splunk", "elastic", "crowdstrike", "sentinel_one"]),
        "mitre_tactic": mitre_tactic,
        "mitre_technique_id": mitre_technique_id,
        "false_positive": false_positive,
        "escalated": severity == "critical" and random.random() < 0.4,
        "data_breach": category == "Data Exfiltration" and severity == "critical" and random.random() < 0.2,
        "detected_at": detected_at.strftime("%Y-%m-%d %H:%M:%S"),
        "responded_at": responded_at.strftime("%Y-%m-%d %H:%M:%S"),
        "resolved_at": resolved_at.strftime("%Y-%m-%d %H:%M:%S") if resolved_at else None,
        "risk_score": round(random.uniform(1, 10), 1),
    }


def generate_wazuh_alerts(count: int) -> list:
    alerts = []
    level_by_severity = {"critical": 15, "high": 12, "medium": 8, "low": 4, "info": 1}

    for i in range(count):
        incident = generate_incident(i, days_back_max=90)
        level = level_by_severity.get(incident["severity"], 7)

        alerts.append({
            "timestamp": incident["detected_at"].replace(" ", "T") + ".000+0000",
            "rule": {
                "id": str(1000 + i),
                "level": level,
                "description": incident["title"],
                "groups": [incident["attack_category"].lower().replace(" ", "_")],
                "mitre": {
                    "tactic": [incident["mitre_tactic"]] if incident["mitre_tactic"] else [],
                    "technique": [incident["attack_category"]],
                    "id": [incident["mitre_technique_id"]] if incident["mitre_technique_id"] else [],
                },
            },
            "agent": {"name": incident["affected_host"], "ip": incident["destination_ip"]},
            "data": {"srcip": incident["source_ip"], "dstuser": incident["affected_user"]},
            "full_log": incident["description"],
        })

    return alerts


def generate_splunk_csv_rows(count: int) -> list:
    rows = []
    for i in range(count):
        incident = generate_incident(i + 10000, days_back_max=90)
        rows.append({
            "_time": incident["detected_at"],
            "urgency": incident["severity"],
            "alert_name": incident["title"],
            "src": incident["source_ip"],
            "dest": incident["destination_ip"],
            "host": incident["affected_host"],
            "user": incident["affected_user"] or "",
            "status": incident["status"],
            "category": incident["attack_category"],
            "risk_score": str(int(incident["risk_score"] * 10)),
        })
    return rows


def generate_elastic_logs(count: int) -> list:
    logs = []
    for i in range(count):
        incident = generate_incident(i + 20000, days_back_max=90)
        logs.append({
            "@timestamp": incident["detected_at"].replace(" ", "T") + "Z",
            "rule": {"name": incident["title"], "severity": incident["severity"], "description": incident["description"]},
            "source": {"ip": incident["source_ip"]},
            "destination": {"ip": incident["destination_ip"]},
            "host": {"name": incident["affected_host"]},
            "user": {"name": incident["affected_user"]} if incident["affected_user"] else {},
            "event": {"category": incident["attack_category"], "action": "detected"},
            "threat": {
                "tactic": {"name": [incident["mitre_tactic"]] if incident["mitre_tactic"] else []},
                "technique": {"id": [incident["mitre_technique_id"]] if incident["mitre_technique_id"] else []},
            },
        })
    return logs


def write_json(data, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def write_csv(rows: list, path: Path):
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_excel(rows: list, path: Path):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "SIEM Incidents"

    if not rows:
        wb.save(path)
        return

    headers = list(rows[0].keys())
    header_fill = PatternFill(start_color="0A0E27", end_color="0A0E27", fill_type="solid")
    header_font = Font(color="00D9FF", bold=True)

    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx, value=header.replace("_", " ").title())
        cell.fill = header_fill
        cell.font = header_font

    for row_idx, row_data in enumerate(rows, start=2):
        for col_idx, header in enumerate(headers, start=1):
            value = row_data.get(header)
            ws.cell(row=row_idx, column=col_idx, value=value if value is not None else "")

    for col_idx in range(1, len(headers) + 1):
        ws.column_dimensions[chr(64 + col_idx) if col_idx <= 26 else "A"].width = 18

    wb.save(path)


def print_header(text: str):
    print("\n" + "=" * 60)
    print(text)
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="Generate realistic sample SOC data for SOC Insight AI")
    parser.add_argument("--count", type=int, default=500, help="Total approximate incident count across all sample files (default: 500)")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for reproducible data generation")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    print_header("SOC Insight AI - Sample Data Generator")
    print(f"  Target total incidents: ~{args.count}")

    per_source = max(10, args.count // 4)

    print(f"\n  Generating {per_source} Wazuh alerts...")
    wazuh_data = generate_wazuh_alerts(per_source)
    wazuh_path = settings.SAMPLES_DIR / "sample_wazuh_alerts.json"
    write_json(wazuh_data, wazuh_path)
    print(f"  Written: {wazuh_path} ({len(wazuh_data)} alerts)")

    print(f"\n  Generating {per_source} Splunk CSV rows...")
    splunk_data = generate_splunk_csv_rows(per_source)
    splunk_path = settings.SAMPLES_DIR / "sample_splunk_export.csv"
    write_csv(splunk_data, splunk_path)
    print(f"  Written: {splunk_path} ({len(splunk_data)} rows)")

    print(f"\n  Generating {per_source} Elastic/ECS logs...")
    elastic_data = generate_elastic_logs(per_source)
    elastic_path = settings.SAMPLES_DIR / "sample_elastic_logs.json"
    write_json(elastic_data, elastic_path)
    print(f"  Written: {elastic_path} ({len(elastic_data)} logs)")

    print(f"\n  Generating {per_source} SIEM incident rows for Excel...")
    excel_rows = [generate_incident(i + 30000, days_back_max=90) for i in range(per_source)]
    excel_path = settings.SAMPLES_DIR / "sample_siem_incidents.xlsx"
    write_excel(excel_rows, excel_path)
    print(f"  Written: {excel_path} ({len(excel_rows)} rows)")

    print_header("Sample Data Generation Complete")
    total_generated = len(wazuh_data) + len(splunk_data) + len(elastic_data) + len(excel_rows)
    print(f"  Total sample incidents generated: {total_generated}")
    print(f"  Output directory: {settings.SAMPLES_DIR}")
    print("\n  Upload these files via the platform's File Upload page or:")
    print("  POST /api/v1/upload/ with each file to populate the database.")
    print()


if __name__ == "__main__":
    main()