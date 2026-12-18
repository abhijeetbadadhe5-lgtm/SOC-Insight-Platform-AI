from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Dict, Any


class BaseParser(ABC):

    SEVERITY_MAP = {
        "critical": "critical", "crit": "critical", "0": "critical",
        "high": "high", "1": "high", "error": "high",
        "medium": "medium", "med": "medium", "2": "medium", "warning": "medium", "warn": "medium",
        "low": "low", "3": "low", "notice": "low",
        "info": "info", "information": "info", "informational": "info", "4": "info", "debug": "info",
    }

    STATUS_MAP = {
        "open": "open", "new": "open", "active": "open",
        "in_progress": "in_progress", "inprogress": "in_progress", "investigating": "in_progress",
        "assigned": "in_progress", "acknowledged": "in_progress",
        "resolved": "resolved", "fixed": "resolved", "mitigated": "resolved",
        "closed": "closed", "done": "closed", "completed": "closed",
        "false_positive": "false_positive", "fp": "false_positive", "benign": "false_positive",
    }

    ATTACK_CATEGORY_KEYWORDS = {
        "Malware": ["malware", "virus", "trojan", "worm", "spyware", "adware", "rootkit", "backdoor"],
        "Ransomware": ["ransomware", "ransom", "encrypt", "cryptolocker", "wannacry", "ryuk", "lockbit"],
        "Phishing": ["phishing", "spear phish", "whaling", "smishing", "vishing", "credential harvest"],
        "Brute Force": ["brute force", "bruteforce", "password spray", "credential stuff", "multiple failed login"],
        "DDoS": ["ddos", "dos attack", "denial of service", "flood", "amplification"],
        "SQL Injection": ["sql injection", "sqli", "sql inject", "union select", "drop table"],
        "XSS": ["xss", "cross-site scripting", "script inject", "stored xss", "reflected xss"],
        "Privilege Escalation": ["privilege escalation", "privesc", "sudo abuse", "uac bypass", "token impersonation"],
        "Lateral Movement": ["lateral movement", "pass the hash", "pass the ticket", "wmi", "psexec", "remote exec"],
        "Command & Control": ["c2", "c&c", "command and control", "beacon", "cobalt strike", "metasploit"],
        "Data Exfiltration": ["exfiltration", "data theft", "data leak", "exfil", "large upload", "dns tunnel"],
        "Insider Threat": ["insider threat", "insider", "rogue employee", "unauthorized access by employee"],
        "Credential Theft": ["credential theft", "mimikatz", "lsass", "credential dump", "kerberoasting", "dcsync"],
        "Web Application Attack": ["web attack", "owasp", "lfi", "rfi", "path traversal", "ssrf", "xxe"],
        "Network Intrusion": ["intrusion", "network scan", "port scan", "nmap", "reconnaissance"],
        "Zero-Day Exploit": ["zero-day", "0day", "zero day", "exploit", "cve-"],
        "Supply Chain Attack": ["supply chain", "software supply", "dependency confusion", "typosquatting"],
        "Man-in-the-Middle": ["mitm", "man-in-the-middle", "arp spoof", "ssl strip", "ssl intercept"],
        "Social Engineering": ["social engineering", "pretexting", "baiting", "quid pro quo"],
        "Unauthorized Access": ["unauthorized access", "unauthorized login", "policy violation", "after hours access"],
    }

    @abstractmethod
    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        pass

    def normalize_severity(self, value: str) -> str:
        if not value:
            return "medium"
        return self.SEVERITY_MAP.get(str(value).strip().lower(), "medium")

    def normalize_status(self, value: str) -> str:
        if not value:
            return "open"
        return self.STATUS_MAP.get(str(value).strip().lower(), "open")

    def detect_attack_category(self, text: str) -> str:
        if not text:
            return "Other"
        text_lower = text.lower()
        for category, keywords in self.ATTACK_CATEGORY_KEYWORDS.items():
            for keyword in keywords:
                if keyword in text_lower:
                    return category
        return "Other"

    def safe_str(self, value: Any, max_len: int = 512) -> str:
        if value is None:
            return ""
        return str(value).strip()[:max_len]

    def safe_int(self, value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def safe_float(self, value: Any) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0