import re
from typing import Optional, List
from app.config import settings, SEVERITY_LEVELS, INCIDENT_STATUSES


def validate_ip_address(ip: str) -> bool:
    ipv4 = r"^(\d{1,3}\.){3}\d{1,3}$"
    ipv6 = r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$"
    if re.match(ipv4, ip):
        return all(0 <= int(p) <= 255 for p in ip.split("."))
    return bool(re.match(ipv6, ip))


def validate_severity(severity: str) -> bool:
    return severity.lower() in SEVERITY_LEVELS


def validate_incident_status(status: str) -> bool:
    return status.lower() in INCIDENT_STATUSES


def validate_cve_id(cve: str) -> bool:
    return bool(re.match(r"^CVE-\d{4}-\d{4,}$", cve, re.IGNORECASE))


def validate_mitre_technique(technique: str) -> bool:
    return bool(re.match(r"^T\d{4}(\.\d{3})?$", technique))


def validate_file_extension(filename: str) -> bool:
    from pathlib import Path
    ext = Path(filename).suffix.lower()
    return ext in settings.ALLOWED_EXTENSIONS


def validate_file_size(size_bytes: int) -> bool:
    return size_bytes <= settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024


def validate_hash(value: str) -> bool:
    patterns = {32: r"^[a-fA-F0-9]{32}$", 40: r"^[a-fA-F0-9]{40}$", 64: r"^[a-fA-F0-9]{64}$"}
    return any(re.match(p, value) for p in patterns.values())


def validate_domain(domain: str) -> bool:
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return bool(re.match(pattern, domain))


def validate_risk_score(score) -> bool:
    try:
        return 0.0 <= float(score) <= 10.0
    except (TypeError, ValueError):
        return False


def sanitize_string(value: str, max_length: int = 500) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"[<>\"'%;()&+]", "", str(value))
    return cleaned.strip()[:max_length]


def validate_cve_list(cves: List[str]) -> List[str]:
    return [c for c in cves if validate_cve_id(c)]


def validate_ioc_list(iocs: List[str]) -> List[str]:
    valid = []
    for ioc in iocs:
        if validate_ip_address(ioc) or validate_domain(ioc) or validate_hash(ioc):
            valid.append(ioc)
    return valid