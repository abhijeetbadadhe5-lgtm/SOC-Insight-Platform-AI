import os
from pathlib import Path
from functools import lru_cache
from pydantic_settings import BaseSettings


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    APP_NAME: str = "SOC Insight AI"
    APP_VERSION: str = "1.0.0"
    APP_DESCRIPTION: str = "Enterprise SOC Analytics & Reporting Platform"
    DEBUG: bool = False

    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    DATABASE_URL: str = f"sqlite:///{BASE_DIR}/soc_insight.db"

    GROQ_API_KEY: str = ""
    GROQ_MODEL: str = "llama3-70b-8192"
    GROQ_MAX_TOKENS: int = 4096
    GROQ_TEMPERATURE: float = 0.3

    UPLOAD_DIR: Path = BASE_DIR / "data" / "uploads"
    REPORTS_DIR: Path = BASE_DIR / "data" / "reports"
    EXPORTS_DIR: Path = BASE_DIR / "data" / "exports"
    SAMPLES_DIR: Path = BASE_DIR / "data" / "samples"
    MITRE_DIR: Path = BASE_DIR / "data" / "mitre"

    MAX_UPLOAD_SIZE_MB: int = 50
    ALLOWED_EXTENSIONS: list = [".csv", ".json", ".xlsx", ".xls", ".log", ".txt"]

    CORS_ORIGINS: list = ["*"]

    SEVERITY_WEIGHTS: dict = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 1,
        "info": 0,
    }

    SOC_MATURITY_THRESHOLDS: dict = {
        "initial": (0, 20),
        "developing": (21, 40),
        "defined": (41, 60),
        "managed": (61, 80),
        "optimizing": (81, 100),
    }

    MTTD_TARGET_HOURS: float = 1.0
    MTTR_TARGET_HOURS: float = 4.0
    FALSE_POSITIVE_TARGET_PCT: float = 15.0
    CLOSURE_RATE_TARGET_PCT: float = 95.0
    DETECTION_RATE_TARGET_PCT: float = 90.0

    MITRE_ATTACK_URL: str = "https://attack.mitre.org"
    COMPLIANCE_FRAMEWORKS: list = ["NIST CSF", "ISO 27001", "CIS Controls", "SOC 2", "PCI DSS"]

    REPORT_TYPES: list = [
        "quarterly_ir",
        "halfyearly_soc",
        "executive_security",
        "risk_assessment",
        "management_dashboard",
    ]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True

    def create_directories(self):
        for directory in [
            self.UPLOAD_DIR,
            self.REPORTS_DIR,
            self.EXPORTS_DIR,
            self.SAMPLES_DIR,
            self.MITRE_DIR,
        ]:
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache()
def get_settings() -> Settings:
    settings = Settings()
    settings.create_directories()
    return settings


settings = get_settings()

ROLE_PERMISSIONS = {
    "admin": [
        "view_dashboard", "upload_files", "view_incidents", "manage_incidents",
        "view_analytics", "generate_reports", "view_reports", "manage_users",
        "view_ai_insights", "query_ai", "view_mitre", "export_data",
        "schedule_reports", "manage_settings",
    ],
    "soc_manager": [
        "view_dashboard", "upload_files", "view_incidents", "manage_incidents",
        "view_analytics", "generate_reports", "view_reports",
        "view_ai_insights", "query_ai", "view_mitre", "export_data",
        "schedule_reports",
    ],
    "security_engineer": [
        "view_dashboard", "upload_files", "view_incidents", "manage_incidents",
        "view_analytics", "generate_reports", "view_reports",
        "view_ai_insights", "query_ai", "view_mitre", "export_data",
    ],
    "soc_analyst": [
        "view_dashboard", "upload_files", "view_incidents", "manage_incidents",
        "view_analytics", "view_reports", "view_ai_insights", "query_ai",
        "view_mitre",
    ],
    "incident_responder": [
        "view_dashboard", "view_incidents", "manage_incidents",
        "view_analytics", "view_reports", "view_ai_insights", "view_mitre",
    ],
    "viewer": [
        "view_dashboard", "view_incidents", "view_analytics", "view_reports",
    ],
}

ATTACK_CATEGORIES = [
    "Malware", "Phishing", "Ransomware", "DDoS", "Insider Threat",
    "Data Exfiltration", "Brute Force", "SQL Injection", "XSS",
    "Privilege Escalation", "Lateral Movement", "Command & Control",
    "Zero-Day Exploit", "Social Engineering", "Supply Chain Attack",
    "Man-in-the-Middle", "DNS Spoofing", "Web Application Attack",
    "Network Intrusion", "Credential Theft", "Unauthorized Access", "Other",
]

INCIDENT_STATUSES = ["open", "in_progress", "resolved", "closed", "false_positive"]
SEVERITY_LEVELS = ["critical", "high", "medium", "low", "info"]

MITRE_TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]