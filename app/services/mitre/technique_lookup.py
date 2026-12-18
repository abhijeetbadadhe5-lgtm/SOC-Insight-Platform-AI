from typing import Optional, Dict, Any, List
import logging

logger = logging.getLogger("soc_insight_ai.mitre.technique_lookup")


class TechniqueLookup:

    TECHNIQUE_DATABASE = {
        "T1078": {"name": "Valid Accounts", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1566": {"name": "Phishing", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1566.001": {"name": "Spearphishing Attachment", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1566.002": {"name": "Spearphishing Link", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1133": {"name": "External Remote Services", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1195": {"name": "Supply Chain Compromise", "tactic": "Initial Access", "tactic_id": "TA0001"},
        "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution", "tactic_id": "TA0002"},
        "T1059.001": {"name": "PowerShell", "tactic": "Execution", "tactic_id": "TA0002"},
        "T1059.003": {"name": "Windows Command Shell", "tactic": "Execution", "tactic_id": "TA0002"},
        "T1204": {"name": "User Execution", "tactic": "Execution", "tactic_id": "TA0002"},
        "T1106": {"name": "Native API", "tactic": "Execution", "tactic_id": "TA0002"},
        "T1053": {"name": "Scheduled Task/Job", "tactic": "Execution", "tactic_id": "TA0002"},
        "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence", "tactic_id": "TA0003"},
        "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence", "tactic_id": "TA0003"},
        "T1136": {"name": "Create Account", "tactic": "Persistence", "tactic_id": "TA0003"},
        "T1098": {"name": "Account Manipulation", "tactic": "Persistence", "tactic_id": "TA0003"},
        "T1505": {"name": "Server Software Component", "tactic": "Persistence", "tactic_id": "TA0003"},
        "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation", "tactic_id": "TA0004"},
        "T1055": {"name": "Process Injection", "tactic": "Privilege Escalation", "tactic_id": "TA0004"},
        "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation", "tactic_id": "TA0004"},
        "T1134": {"name": "Access Token Manipulation", "tactic": "Privilege Escalation", "tactic_id": "TA0004"},
        "T1027": {"name": "Obfuscated Files or Information", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
        "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
        "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
        "T1036": {"name": "Masquerading", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
        "T1112": {"name": "Modify Registry", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
        "T1140": {"name": "Deobfuscate/Decode Files or Information", "tactic": "Defense Evasion", "tactic_id": "TA0005"},
        "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1003.001": {"name": "LSASS Memory", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1110": {"name": "Brute Force", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1110.001": {"name": "Password Guessing", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1110.003": {"name": "Password Spraying", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1555": {"name": "Credentials from Password Stores", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1558": {"name": "Steal or Forge Kerberos Tickets", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1558.003": {"name": "Kerberoasting", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1003.003": {"name": "NTDS", "tactic": "Credential Access", "tactic_id": "TA0006"},
        "T1087": {"name": "Account Discovery", "tactic": "Discovery", "tactic_id": "TA0007"},
        "T1018": {"name": "Remote System Discovery", "tactic": "Discovery", "tactic_id": "TA0007"},
        "T1082": {"name": "System Information Discovery", "tactic": "Discovery", "tactic_id": "TA0007"},
        "T1046": {"name": "Network Service Discovery", "tactic": "Discovery", "tactic_id": "TA0007"},
        "T1083": {"name": "File and Directory Discovery", "tactic": "Discovery", "tactic_id": "TA0007"},
        "T1021": {"name": "Remote Services", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
        "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
        "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
        "T1570": {"name": "Lateral Tool Transfer", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
        "T1550": {"name": "Use Alternate Authentication Material", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
        "T1550.002": {"name": "Pass the Hash", "tactic": "Lateral Movement", "tactic_id": "TA0008"},
        "T1560": {"name": "Archive Collected Data", "tactic": "Collection", "tactic_id": "TA0009"},
        "T1113": {"name": "Screen Capture", "tactic": "Collection", "tactic_id": "TA0009"},
        "T1115": {"name": "Clipboard Data", "tactic": "Collection", "tactic_id": "TA0009"},
        "T1005": {"name": "Data from Local System", "tactic": "Collection", "tactic_id": "TA0009"},
        "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control", "tactic_id": "TA0011"},
        "T1071.001": {"name": "Web Protocols", "tactic": "Command and Control", "tactic_id": "TA0011"},
        "T1090": {"name": "Proxy", "tactic": "Command and Control", "tactic_id": "TA0011"},
        "T1105": {"name": "Ingress Tool Transfer", "tactic": "Command and Control", "tactic_id": "TA0011"},
        "T1572": {"name": "Protocol Tunneling", "tactic": "Command and Control", "tactic_id": "TA0011"},
        "T1568": {"name": "Dynamic Resolution", "tactic": "Command and Control", "tactic_id": "TA0011"},
        "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "tactic_id": "TA0010"},
        "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "tactic_id": "TA0010"},
        "T1567": {"name": "Exfiltration Over Web Service", "tactic": "Exfiltration", "tactic_id": "TA0010"},
        "T1029": {"name": "Scheduled Transfer", "tactic": "Exfiltration", "tactic_id": "TA0010"},
        "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact", "tactic_id": "TA0040"},
        "T1490": {"name": "Inhibit System Recovery", "tactic": "Impact", "tactic_id": "TA0040"},
        "T1485": {"name": "Data Destruction", "tactic": "Impact", "tactic_id": "TA0040"},
        "T1498": {"name": "Network Denial of Service", "tactic": "Impact", "tactic_id": "TA0040"},
        "T1531": {"name": "Account Access Removal", "tactic": "Impact", "tactic_id": "TA0040"},
        "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance", "tactic_id": "TA0043"},
        "T1592": {"name": "Gather Victim Host Information", "tactic": "Reconnaissance", "tactic_id": "TA0043"},
        "T1589": {"name": "Gather Victim Identity Information", "tactic": "Reconnaissance", "tactic_id": "TA0043"},
        "T1583": {"name": "Acquire Infrastructure", "tactic": "Resource Development", "tactic_id": "TA0042"},
        "T1587": {"name": "Develop Capabilities", "tactic": "Resource Development", "tactic_id": "TA0042"},
        "T1588": {"name": "Obtain Capabilities", "tactic": "Resource Development", "tactic_id": "TA0042"},
    }

    NAME_TO_ID_INDEX = {v["name"].lower(): k for k, v in TECHNIQUE_DATABASE.items()}

    def get_by_id(self, technique_id: str) -> Optional[Dict[str, Any]]:
        if not technique_id:
            return None
        normalized = technique_id.strip().upper()
        entry = self.TECHNIQUE_DATABASE.get(normalized)
        if entry:
            return {"technique_id": normalized, **entry}
        return None

    def get_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        if not name:
            return None
        technique_id = self.NAME_TO_ID_INDEX.get(name.strip().lower())
        if technique_id:
            return {"technique_id": technique_id, **self.TECHNIQUE_DATABASE[technique_id]}
        return None

    def search_by_keyword(self, keyword: str, limit: int = 10) -> List[Dict[str, Any]]:
        if not keyword:
            return []
        keyword_lower = keyword.strip().lower()
        results = []
        for technique_id, data in self.TECHNIQUE_DATABASE.items():
            if keyword_lower in data["name"].lower() or keyword_lower in technique_id.lower():
                results.append({"technique_id": technique_id, **data})
            if len(results) >= limit:
                break
        return results

    def get_techniques_by_tactic(self, tactic: str) -> List[Dict[str, Any]]:
        if not tactic:
            return []
        tactic_lower = tactic.strip().lower()
        results = []
        for technique_id, data in self.TECHNIQUE_DATABASE.items():
            if data["tactic"].lower() == tactic_lower:
                results.append({"technique_id": technique_id, **data})
        return results

    def get_parent_technique(self, sub_technique_id: str) -> Optional[str]:
        if "." not in sub_technique_id:
            return None
        return sub_technique_id.split(".")[0]

    def is_sub_technique(self, technique_id: str) -> bool:
        return "." in technique_id

    def validate_technique_id(self, technique_id: str) -> bool:
        if not technique_id:
            return False
        normalized = technique_id.strip().upper()
        return normalized in self.TECHNIQUE_DATABASE

    def get_all_technique_ids(self) -> List[str]:
        return list(self.TECHNIQUE_DATABASE.keys())

    def get_technique_count(self) -> int:
        return len(self.TECHNIQUE_DATABASE)

    def enrich_technique_list(self, technique_ids: List[str]) -> List[Dict[str, Any]]:
        enriched = []
        for tid in technique_ids:
            data = self.get_by_id(tid)
            if data:
                enriched.append(data)
            else:
                enriched.append({"technique_id": tid, "name": "Unknown Technique", "tactic": "Unknown", "tactic_id": None})
        return enriched