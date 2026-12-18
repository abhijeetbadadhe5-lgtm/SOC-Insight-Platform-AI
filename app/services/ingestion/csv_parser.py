from pathlib import Path
from typing import List, Dict, Any
import pandas as pd
import logging
import re

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.csv")


class CSVParser(BaseParser):

    SEVERITY_COLUMNS = ["severity", "level", "priority", "risk_level", "alert_severity", "threat_level", "sev"]
    STATUS_COLUMNS = ["status", "state", "resolution", "disposition", "incident_status", "event_status"]
    TIMESTAMP_COLUMNS = [
        "timestamp", "time", "datetime", "date", "created_at", "event_time",
        "alert_time", "detected_at", "start_time", "occurred_at", "log_time",
    ]
    TITLE_COLUMNS = ["title", "name", "alert_name", "event_name", "description", "message", "summary", "event_type"]
    SOURCE_IP_COLUMNS = ["source_ip", "src_ip", "src", "source", "attacker_ip", "client_ip", "remote_ip"]
    DEST_IP_COLUMNS = ["destination_ip", "dest_ip", "dst_ip", "dst", "destination", "target_ip", "server_ip"]
    HOST_COLUMNS = ["host", "hostname", "affected_host", "machine", "computer", "endpoint", "device"]
    USER_COLUMNS = ["user", "username", "affected_user", "account", "user_account", "actor", "subject_user"]
    ANALYST_COLUMNS = ["analyst", "assigned_to", "assigned_analyst", "owner", "handler", "responder"]
    CATEGORY_COLUMNS = ["category", "type", "attack_type", "threat_type", "event_category", "class", "classification"]
    MITRE_TACTIC_COLUMNS = ["mitre_tactic", "tactic", "attack_tactic", "kill_chain_phase"]
    MITRE_TECHNIQUE_COLUMNS = ["mitre_technique", "technique", "attack_technique", "technique_name"]
    MITRE_TECHNIQUE_ID_COLUMNS = ["mitre_technique_id", "technique_id", "attack_id", "mitre_id"]

    def _find_column(self, df_columns: List[str], candidates: List[str]) -> str:
        normalized = {c.lower().replace(" ", "_").replace("-", "_"): c for c in df_columns}
        for candidate in candidates:
            if candidate in normalized:
                return normalized[candidate]
        return None

    def _parse_timestamp(self, series: pd.Series) -> pd.Series:
        formats = [
            "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d",
            "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S",
            "%Y/%m/%d %H:%M:%S", "%b %d %H:%M:%S", "%d %b %Y %H:%M:%S",
        ]
        for fmt in formats:
            try:
                parsed = pd.to_datetime(series, format=fmt, errors="coerce")
                if parsed.notna().sum() > 0:
                    return parsed
            except (ValueError, TypeError):
                continue
        return pd.to_datetime(series, infer_datetime_format=True, errors="coerce")

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        logger.info(f"Parsing CSV file: {file_path}")

        encodings = ["utf-8", "utf-8-sig", "latin-1", "cp1252", "iso-8859-1"]
        df = None
        for enc in encodings:
            try:
                df = pd.read_csv(file_path, encoding=enc, low_memory=False, on_bad_lines="skip")
                break
            except (UnicodeDecodeError, UnicodeError):
                continue

        if df is None or df.empty:
            logger.warning(f"Could not read CSV or file is empty: {file_path}")
            return []

        df.columns = [str(c).strip() for c in df.columns]
        df = df.dropna(how="all")

        col_severity = self._find_column(df.columns.tolist(), self.SEVERITY_COLUMNS)
        col_status = self._find_column(df.columns.tolist(), self.STATUS_COLUMNS)
        col_ts = self._find_column(df.columns.tolist(), self.TIMESTAMP_COLUMNS)
        col_title = self._find_column(df.columns.tolist(), self.TITLE_COLUMNS)
        col_src_ip = self._find_column(df.columns.tolist(), self.SOURCE_IP_COLUMNS)
        col_dst_ip = self._find_column(df.columns.tolist(), self.DEST_IP_COLUMNS)
        col_host = self._find_column(df.columns.tolist(), self.HOST_COLUMNS)
        col_user = self._find_column(df.columns.tolist(), self.USER_COLUMNS)
        col_analyst = self._find_column(df.columns.tolist(), self.ANALYST_COLUMNS)
        col_category = self._find_column(df.columns.tolist(), self.CATEGORY_COLUMNS)
        col_mitre_tactic = self._find_column(df.columns.tolist(), self.MITRE_TACTIC_COLUMNS)
        col_mitre_technique = self._find_column(df.columns.tolist(), self.MITRE_TECHNIQUE_COLUMNS)
        col_mitre_technique_id = self._find_column(df.columns.tolist(), self.MITRE_TECHNIQUE_ID_COLUMNS)

        if col_ts:
            df[col_ts] = self._parse_timestamp(df[col_ts])

        results = []
        for idx, row in df.iterrows():
            def get(col):
                if col and col in df.columns:
                    val = row[col]
                    return None if pd.isna(val) else str(val).strip()
                return None

            title_val = get(col_title) or f"Security Incident Row {idx + 1}"
            severity_raw = get(col_severity) or "medium"
            severity = self.normalize_severity(severity_raw)

            category_text = get(col_category) or ""
            if not category_text:
                category_text = title_val
            attack_category = self.detect_attack_category(category_text)

            ts_val = None
            if col_ts and col_ts in df.columns:
                ts_raw = row[col_ts]
                if pd.notna(ts_raw):
                    try:
                        ts_val = pd.Timestamp(ts_raw).to_pydatetime()
                    except (ValueError, TypeError):
                        ts_val = None

            raw_row = {k: (None if pd.isna(v) else str(v)) for k, v in row.items()}

            results.append({
                "title": title_val,
                "description": title_val,
                "severity": severity,
                "status": self.normalize_status(get(col_status) or "open"),
                "attack_category": attack_category,
                "source_ip": get(col_src_ip),
                "destination_ip": get(col_dst_ip),
                "affected_host": get(col_host),
                "affected_user": get(col_user),
                "assigned_analyst": get(col_analyst),
                "mitre_tactic": get(col_mitre_tactic),
                "mitre_technique": get(col_mitre_technique),
                "mitre_technique_id": get(col_mitre_technique_id),
                "detected_at": ts_val,
                "source_tool": "csv_import",
                "false_positive": False,
                "raw": raw_row,
            })

        logger.info(f"CSV parser extracted {len(results)} rows from {file_path.name}")
        return results