from typing import List, Any, Dict
from collections import Counter, defaultdict
import logging

logger = logging.getLogger("soc_insight_ai.analytics.attack_categorizer")


class AttackCategorizer:

    CATEGORY_SEVERITY_BASELINE = {
        "Ransomware": "critical", "Zero-Day Exploit": "critical", "Data Exfiltration": "high",
        "Supply Chain Attack": "critical", "Insider Threat": "high", "Credential Theft": "high",
        "Lateral Movement": "high", "Command & Control": "high", "Privilege Escalation": "high",
        "Malware": "medium", "Phishing": "medium", "Brute Force": "medium",
        "SQL Injection": "medium", "XSS": "medium", "DDoS": "medium",
        "Network Intrusion": "medium", "Unauthorized Access": "medium",
        "Web Application Attack": "medium", "Man-in-the-Middle": "medium",
        "Social Engineering": "low", "Other": "low",
    }

    def get_category_breakdown(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        total = len(incidents)
        category_counts = Counter(i.attack_category or "Other" for i in incidents)

        result = []
        for category, count in category_counts.most_common():
            cat_incidents = [i for i in incidents if (i.attack_category or "Other") == category]
            critical = sum(1 for i in cat_incidents if i.severity == "critical")
            high = sum(1 for i in cat_incidents if i.severity == "high")

            result.append({
                "category": category,
                "count": count,
                "percentage": round((count / total * 100) if total > 0 else 0, 2),
                "critical_count": critical,
                "high_count": high,
                "baseline_severity": self.CATEGORY_SEVERITY_BASELINE.get(category, "medium"),
            })

        return result

    def get_category_chart_data(self, incidents: List[Any], top_n: int = 10) -> Dict[str, Any]:
        breakdown = self.get_category_breakdown(incidents)[:top_n]
        return {
            "labels": [b["category"] for b in breakdown],
            "values": [b["count"] for b in breakdown],
        }

    def get_category_severity_matrix(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        matrix = defaultdict(lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})

        for incident in incidents:
            category = incident.attack_category or "Other"
            severity = incident.severity if incident.severity in matrix[category] else "medium"
            matrix[category][severity] += 1

        result = []
        for category, severities in matrix.items():
            total = sum(severities.values())
            result.append({"category": category, "total": total, **severities})

        return sorted(result, key=lambda x: x["total"], reverse=True)

    def identify_emerging_categories(self, current_incidents: List[Any], previous_incidents: List[Any], threshold_pct: float = 50.0) -> List[Dict[str, Any]]:
        current_counts = Counter(i.attack_category or "Other" for i in current_incidents)
        previous_counts = Counter(i.attack_category or "Other" for i in previous_incidents)

        emerging = []
        for category, current_count in current_counts.items():
            previous_count = previous_counts.get(category, 0)
            if previous_count == 0 and current_count >= 3:
                emerging.append({
                    "category": category, "current_count": current_count,
                    "previous_count": 0, "change_pct": 100.0, "status": "new",
                })
            elif previous_count > 0:
                change_pct = round(((current_count - previous_count) / previous_count) * 100, 2)
                if change_pct >= threshold_pct:
                    emerging.append({
                        "category": category, "current_count": current_count,
                        "previous_count": previous_count, "change_pct": change_pct, "status": "increasing",
                    })

        return sorted(emerging, key=lambda x: x["change_pct"], reverse=True)

    def get_category_resolution_rates(self, incidents: List[Any]) -> List[Dict[str, Any]]:
        category_data = defaultdict(lambda: {"total": 0, "resolved": 0})

        for incident in incidents:
            category = incident.attack_category or "Other"
            category_data[category]["total"] += 1
            if incident.status in ["resolved", "closed"]:
                category_data[category]["resolved"] += 1

        result = []
        for category, data in category_data.items():
            rate = round((data["resolved"] / data["total"] * 100) if data["total"] > 0 else 0, 2)
            result.append({"category": category, "total": data["total"], "resolved": data["resolved"], "resolution_rate": rate})

        return sorted(result, key=lambda x: x["resolution_rate"])

    def categorize_by_keyword(self, text: str) -> str:
        if not text:
            return "Other"

        text_lower = text.lower()
        keyword_map = {
            "Ransomware": ["ransomware", "ransom", "encrypt"],
            "Malware": ["malware", "trojan", "virus", "worm"],
            "Phishing": ["phishing", "spear phish"],
            "Brute Force": ["brute force", "password spray"],
            "Data Exfiltration": ["exfiltrat", "data theft", "data leak"],
            "Credential Theft": ["credential", "mimikatz", "password dump"],
            "DDoS": ["ddos", "denial of service"],
            "SQL Injection": ["sql injection", "sqli"],
            "XSS": ["cross-site scripting", "xss"],
            "Privilege Escalation": ["privilege escalation", "privesc"],
            "Lateral Movement": ["lateral movement"],
            "Command & Control": ["c2", "command and control", "beacon"],
            "Insider Threat": ["insider threat"],
            "Unauthorized Access": ["unauthorized access"],
        }

        for category, keywords in keyword_map.items():
            if any(kw in text_lower for kw in keywords):
                return category

        return "Other"

    def get_top_attack_vectors(self, incidents: List[Any], top_n: int = 10) -> List[Dict[str, Any]]:
        vectors = Counter(i.attack_vector for i in incidents if getattr(i, "attack_vector", None))
        return [{"vector": v, "count": c} for v, c in vectors.most_common(top_n)]