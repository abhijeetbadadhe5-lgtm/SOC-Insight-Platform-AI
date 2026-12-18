from pathlib import Path
from typing import List, Dict, Any
import logging
from datetime import datetime

from app.services.ingestion.base_parser import BaseParser

logger = logging.getLogger("soc_insight_ai.ingestion.excel")


class ExcelParser(BaseParser):

    SEVERITY_COLS = ["severity", "level", "priority", "risk_level", "alert_severity", "threat_level", "sev", "risk"]
    STATUS_COLS = ["status", "state", "resolution", "disposition", "incident_status", "event_status"]
    TIMESTAMP_COLS = [
        "timestamp", "time", "datetime", "date", "created_at", "event_time",
        "alert_time", "detected_at", "start_time", "occurred_at", "log_time", "incident_date",
    ]
    TITLE_COLS = ["title", "name", "alert_name", "event_name", "description", "message", "summary", "incident_name"]
    SOURCE_IP_COLS = ["source_ip", "src_ip", "source", "attacker_ip", "client_ip", "remote_ip", "src"]
    DEST_IP_COLS = ["destination_ip", "dest_ip", "dst_ip", "destination", "target_ip", "server_ip", "dst"]
    HOST_COLS = ["host", "hostname", "affected_host", "machine", "computer", "endpoint", "device", "asset"]
    USER_COLS = ["user", "username", "affected_user", "account", "user_account", "actor", "analyst_user"]
    ANALYST_COLS = ["analyst", "assigned_to", "assigned_analyst", "owner", "handler", "responder", "assignee"]
    CATEGORY_COLS = ["category", "type", "attack_type", "threat_type", "event_category", "class", "classification"]
    MITRE_TACTIC_COLS = ["mitre_tactic", "tactic", "attack_tactic", "kill_chain"]
    MITRE_TECHNIQUE_COLS = ["mitre_technique", "technique", "attack_technique", "technique_name"]
    MITRE_TECHNIQUE_ID_COLS = ["mitre_technique_id", "technique_id", "attack_id", "mitre_id"]
    RESPONDED_COLS = ["responded_at", "response_time", "response_date", "acknowledged_at"]
    RESOLVED_COLS = ["resolved_at", "resolution_time", "resolution_date", "close_date", "closed_at"]
    FP_COLS = ["false_positive", "fp", "is_false_positive", "false_alarm", "benign"]

    def _find_column(self, columns: List[str], candidates: List[str]) -> str:
        col_map = {c.lower().replace(" ", "_").replace("-", "_"): c for c in columns}
        for candidate in candidates:
            if candidate.lower() in col_map:
                return col_map[candidate.lower()]
        return None

    def _parse_timestamp(self, value: Any) -> datetime:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value
        try:
            import pandas as pd
            ts = pd.Timestamp(value)
            if ts.tzinfo is not None:
                ts = ts.tz_localize(None)
            return ts.to_pydatetime()
        except (ValueError, TypeError):
            pass
        str_val = str(value).strip()
        formats = [
            "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d",
            "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S",
            "%Y/%m/%d %H:%M:%S", "%d/%m/%Y", "%m/%d/%Y",
        ]
        for fmt in formats:
            try:
                return datetime.strptime(str_val[:19], fmt)
            except ValueError:
                continue
        return None

    def _parse_bool(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if value is None:
            return False
        str_val = str(value).strip().lower()
        return str_val in ["true", "yes", "1", "y", "t", "fp"]

    def _read_file(self, file_path: Path):
        import pandas as pd
        engines = ["openpyxl", "xlrd"]
        for engine in engines:
            try:
                xl = pd.ExcelFile(file_path, engine=engine)
                return xl
            except (ValueError, ImportError):
                continue
        return None

    def parse(self, file_path: Path) -> List[Dict[str, Any]]:
        import pandas as pd

        logger.info(f"Parsing Excel file: {file_path}")

        xl = self._read_file(file_path)
        if xl is None:
            logger.error(f"Could not open Excel file: {file_path}")
            return []

        all_results = []

        for sheet_name in xl.sheet_names:
            try:
                df = xl.parse(sheet_name, dtype=str)
                df = df.dropna(how="all")
                if df.empty or len(df.columns) < 2:
                    continue

                df.columns = [str(c).strip() for c in df.columns]
                cols = df.columns.tolist()

                col_severity = self._find_column(cols, self.SEVERITY_COLS)
                col_status = self._find_column(cols, self.STATUS_COLS)
                col_ts = self._find_column(cols, self.TIMESTAMP_COLS)
                col_title = self._find_column(cols, self.TITLE_COLS)
                col_src_ip = self._find_column(cols, self.SOURCE_IP_COLS)
                col_dst_ip = self._find_column(cols, self.DEST_IP_COLS)
                col_host = self._find_column(cols, self.HOST_COLS)
                col_user = self._find_column(cols, self.USER_COLS)
                col_analyst = self._find_column(cols, self.ANALYST_COLS)
                col_category = self._find_column(cols, self.CATEGORY_COLS)
                col_mitre_tactic = self._find_column(cols, self.MITRE_TACTIC_COLS)
                col_mitre_technique = self._find_column(cols, self.MITRE_TECHNIQUE_COLS)
                col_mitre_technique_id = self._find_column(cols, self.MITRE_TECHNIQUE_ID_COLS)
                col_responded = self._find_column(cols, self.RESPONDED_COLS)
                col_resolved = self._find_column(cols, self.RESOLVED_COLS)
                col_fp = self._find_column(cols, self.FP_COLS)

                sheet_results = []
                for idx, row in df.iterrows():
                    def get(col):
                        if col and col in df.columns:
                            val = row[col]
                            if pd.isna(val) if hasattr(pd, 'isna') else val != val:
                                return None
                            str_val = str(val).strip()
                            return str_val if str_val and str_val.lower() not in ["nan", "none", "null", ""] else None
                        return None

                    title = get(col_title) or f"Excel Incident Row {idx + 1}"
                    severity = self.normalize_severity(get(col_severity) or "medium")
                    status = self.normalize_status(get(col_status) or "open")
                    category_raw = get(col_category) or ""
                    attack_category = self.detect_attack_category(category_raw or title)
                    detected_at = self._parse_timestamp(get(col_ts))
                    responded_at = self._parse_timestamp(get(col_responded))
                    resolved_at = self._parse_timestamp(get(col_resolved))
                    false_positive = self._parse_bool(get(col_fp))

                    raw_row = {}
                    for col in cols:
                        val = row[col]
                        raw_row[col] = None if (pd.isna(val) if hasattr(pd, 'isna') else val != val) else str(val)

                    sheet_results.append({
                        "title": title,
                        "description": title,
                        "severity": severity,
                        "status": status,
                        "attack_category": attack_category,
                        "source_ip": get(col_src_ip),
                        "destination_ip": get(col_dst_ip),
                        "affected_host": get(col_host),
                        "affected_user": get(col_user),
                        "assigned_analyst": get(col_analyst),
                        "mitre_tactic": get(col_mitre_tactic),
                        "mitre_technique": get(col_mitre_technique),
                        "mitre_technique_id": get(col_mitre_technique_id),
                        "detected_at": detected_at,
                        "responded_at": responded_at,
                        "resolved_at": resolved_at,
                        "false_positive": false_positive,
                        "source_tool": f"excel_{sheet_name}",
                        "raw": raw_row,
                    })

                logger.info(f"Sheet '{sheet_name}': extracted {len(sheet_results)} rows")
                all_results.extend(sheet_results)

            except Exception as e:
                logger.warning(f"Failed to parse sheet '{sheet_name}': {e}")
                continue

        logger.info(f"Excel parser extracted {len(all_results)} total rows from {file_path.name}")
        return all_results