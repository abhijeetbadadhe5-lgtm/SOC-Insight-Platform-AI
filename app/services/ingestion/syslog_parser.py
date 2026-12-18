from pathlib import Path
from typing import List, Dict, Any, Optional
import re
import logging
from datetime import datetime

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.syslog")


class SyslogParser(BaseParser):

    RFC3164_PATTERN = re.compile(
        r"^<(\d+)>?"
        r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(\S+)\s+"
        r"(\S+):\s*"
        r"(.*)"
    )

    RFC5424_PATTERN = re.compile(
        r"^<(\d+)>1\s+"
        r"(\S+)\s+"
        r"(\S+)\s+"
        r"(\S+)\s+"
        r"(\S+)\s+"
        r"(\S+)\s+"
        r"(\S+)\s+"
        r"(.*)"
    )

    CEF_PATTERN = re.compile(
        r"CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(\d+)\|(.*)"
    )

    LEEF_PATTERN = re.compile(
        r"LEEF:(\d+\.?\d*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)"
    )

    SYSLOG_SEVERITY_MAP = {
        0: "critical", 1: "critical", 2: "critical",
        3: "high", 4: "high",
        5: "medium", 6: "medium",
        7: "low",
    }

    CEF_SEVERITY_MAP = {
        0: "info", 1: "info", 2: "info", 3: "low",
        4: "low", 5: "medium", 6: "medium", 7: "high",
        8: "high", 9: "critical", 10: "critical",
    }

    IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def _priority_to_severity(self, priority: int) -> str:
        sev_code = priority % 8
        return self.SYSLOG_SEVERITY_MAP.get(sev_code, "medium")

    def _parse_syslog_date(self, date_str: str) -> Optional[datetime]:
        formats = [
            "%b %d %H:%M:%S", "%b  %d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S", "%Y %b %d %H:%M:%S",
        ]
        current_year = datetime.utcnow().year
        for fmt in formats:
            try:
                dt = datetime.strptime(date_str.strip(), fmt)
                if dt.year == 1900:
                    dt = dt.replace(year=current_year)
                return dt
            except ValueError:
                continue
        return None

    def _extract_ips(self, text: str):
        ips = self.IP_PATTERN.findall(text)
        private_ranges = ["10.", "192.168.", "172."]
        src_ip = None
        dst_ip = None
        for ip in ips:
            if any(ip.startswith(r) for r in private_ranges):
                if not dst_ip:
                    dst_ip = ip
            else:
                if not src_ip:
                    src_ip = ip
        if not src_ip and ips:
            src_ip = ips[0]
        if not dst_ip and len(ips) > 1:
            dst_ip = ips[1]
        return src_ip, dst_ip

    def _parse_cef_extensions(self, ext_str: str) -> Dict:
        result = {}
        pattern = re.compile(r"(\w+)=((?:[^\\=\s]|\\.)+)")
        for match in pattern.finditer(ext_str):
            result[match.group(1)] = match.group(2).replace("\\=", "=").replace("\\n", "\n")
        return result

    def _parse_cef_line(self, line: str) -> Optional[Dict]:
        match = self.CEF_PATTERN.search(line)
        if not match:
            return None

        vendor = match.group(2)
        product = match.group(3)
        severity_raw = int(match.group(7))
        name = match.group(6)
        ext_str = match.group(8)
        ext = self._parse_cef_extensions(ext_str)

        severity = self.CEF_SEVERITY_MAP.get(min(severity_raw, 10), "medium")
        src_ip = ext.get("src") or ext.get("sourceAddress")
        dst_ip = ext.get("dst") or ext.get("destinationAddress")
        host = ext.get("dhost") or ext.get("destinationHostName") or ext.get("shost")
        user = ext.get("duser") or ext.get("sourceUserName") or ext.get("destinationUserName")

        ts_raw = ext.get("rt") or ext.get("start") or ext.get("end")
        detected_at = None
        if ts_raw:
            try:
                if str(ts_raw).isdigit():
                    detected_at = datetime.utcfromtimestamp(int(ts_raw) / 1000)
                else:
                    detected_at = self._parse_syslog_date(ts_raw)
            except (ValueError, OSError, OverflowError):
                pass

        title = f"{vendor} | {product} | {name}"
        attack_category = self.detect_attack_category(f"{name} {ext.get('cat', '')}")

        return {
            "title": self.safe_str(title),
            "description": self.safe_str(name),
            "severity": severity,
            "status": "open",
            "attack_category": attack_category,
            "source_ip": self.safe_str(src_ip, 64) if src_ip else None,
            "destination_ip": self.safe_str(dst_ip, 64) if dst_ip else None,
            "affected_host": self.safe_str(host, 256) if host else None,
            "affected_user": self.safe_str(user, 256) if user else None,
            "detected_at": detected_at,
            "source_tool": f"cef_{vendor}",
            "false_positive": False,
            "raw": {"cef_line": line, "extensions": ext},
        }

    def _parse_rfc3164_line(self, line: str) -> Optional[Dict]:
        match = self.RFC3164_PATTERN.match(line)
        if not match:
            return None

        priority = int(match.group(1))
        date_str = match.group(2)
        host = match.group(3)
        program = match.group(4)
        message = match.group(5)

        severity = self._priority_to_severity(priority)
        detected_at = self._parse_syslog_date(date_str)
        src_ip, dst_ip = self._extract_ips(message)
        attack_category = self.detect_attack_category(f"{program} {message}")

        return {
            "title": self.safe_str(f"{program}: {message[:128]}"),
            "description": self.safe_str(message),
            "severity": severity,
            "status": "open",
            "attack_category": attack_category,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "affected_host": self.safe_str(host, 256),
            "affected_user": None,
            "detected_at": detected_at,
            "source_tool": f"syslog_{program}",
            "false_positive": False,
            "raw": {"line": line},
        }

    def _parse_generic_line(self, line: str) -> Optional[Dict]:
        if len(line.strip()) < 10:
            return None

        severity = "medium"
        for keyword, level in [
            ("critical", "critical"), ("crit", "critical"), ("fatal", "critical"),
            ("error", "high"), ("err", "high"), ("alert", "high"),
            ("warning", "medium"), ("warn", "medium"),
            ("notice", "low"), ("info", "low"), ("debug", "info"),
        ]:
            if keyword in line.lower():
                severity = level
                break

        src_ip, dst_ip = self._extract_ips(line)
        attack_category = self.detect_attack_category(line)

        ts_match = re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", line)
        detected_at = None
        if ts_match:
            detected_at = self._parse_syslog_date(ts_match.group(0))

        return {
            "title": self.safe_str(line[:200]),
            "description": self.safe_str(line),
            "severity": severity,
            "status": "open",
            "attack_category": attack_category,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "affected_host": None,
            "affected_user": None,
            "detected_at": detected_at,
            "source_tool": "syslog",
            "false_positive": False,
            "raw": {"line": line},
        }

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        logger.info(f"Parsing syslog/log file: {file_path}")

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception as e:
            logger.error(f"Failed to read log file: {e}")
            return []

        results = []
        for line in lines:
            line = line.rstrip("\n").rstrip("\r")
            if not line.strip():
                continue
            try:
                parsed = None
                if "CEF:" in line:
                    parsed = self._parse_cef_line(line)
                if not parsed and line.startswith("<"):
                    parsed = self._parse_rfc3164_line(line)
                if not parsed:
                    parsed = self._parse_generic_line(line)
                if parsed:
                    results.append(parsed)
            except Exception as e:
                logger.warning(f"Failed to parse log line: {e}")

        logger.info(f"Syslog parser extracted {len(results)} events from {file_path.name}")
        return results