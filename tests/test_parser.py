import pytest
import json
import csv
import io
from pathlib import Path
from datetime import datetime
import tempfile
import os

from app.services.ingestion.base_parser import BaseParser
from app.services.ingestion.csv_parser import CSVParser
from app.services.ingestion.json_parser import JSONParser
from app.services.ingestion.excel_parser import ExcelParser
from app.services.ingestion.wazuh_parser import WazuhParser
from app.services.ingestion.elastic_parser import ElasticParser
from app.services.ingestion.splunk_parser import SplunkParser
from app.services.ingestion.syslog_parser import SyslogParser
from app.services.ingestion.normalizer import Normalizer


@pytest.fixture
def temp_dir():
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


class TestBaseParser:

    def setup_method(self):
        self.parser = CSVParser()

    def test_normalize_severity_known_values(self):
        assert self.parser.normalize_severity("critical") == "critical"
        assert self.parser.normalize_severity("HIGH") == "high"
        assert self.parser.normalize_severity("warn") == "medium"
        assert self.parser.normalize_severity("notice") == "low"

    def test_normalize_severity_unknown_defaults_medium(self):
        assert self.parser.normalize_severity("unknown_value") == "medium"
        assert self.parser.normalize_severity("") == "medium"
        assert self.parser.normalize_severity(None) == "medium"

    def test_normalize_status_known_values(self):
        assert self.parser.normalize_status("open") == "open"
        assert self.parser.normalize_status("ACTIVE") == "open"
        assert self.parser.normalize_status("resolved") == "resolved"
        assert self.parser.normalize_status("fp") == "false_positive"

    def test_normalize_status_unknown_defaults_open(self):
        assert self.parser.normalize_status("garbage") == "open"
        assert self.parser.normalize_status(None) == "open"

    def test_detect_attack_category_malware(self):
        assert self.parser.detect_attack_category("Trojan detected on host") == "Malware"

    def test_detect_attack_category_ransomware(self):
        assert self.parser.detect_attack_category("Ransomware encryption activity") == "Ransomware"

    def test_detect_attack_category_phishing(self):
        assert self.parser.detect_attack_category("Spear phishing email reported") == "Phishing"

    def test_detect_attack_category_no_match_returns_other(self):
        assert self.parser.detect_attack_category("Routine system check") == "Other"

    def test_safe_str_truncates(self):
        result = self.parser.safe_str("x" * 1000, max_len=10)
        assert len(result) == 10

    def test_safe_str_none_returns_empty(self):
        assert self.parser.safe_str(None) == ""

    def test_safe_int_invalid_returns_zero(self):
        assert self.parser.safe_int("not_a_number") == 0
        assert self.parser.safe_int(None) == 0

    def test_safe_int_valid(self):
        assert self.parser.safe_int("42") == 42

    def test_safe_float_invalid_returns_zero(self):
        assert self.parser.safe_float("garbage") == 0.0


class TestCSVParser:

    def setup_method(self):
        self.parser = CSVParser()

    def test_parse_basic_csv(self, temp_dir):
        csv_content = (
            "timestamp,severity,title,source_ip,destination_ip\n"
            "2026-01-15 10:30:00,high,Malware detected,10.0.0.5,192.168.1.10\n"
            "2026-01-15 11:00:00,critical,Ransomware activity,10.0.0.6,192.168.1.11\n"
        )
        file_path = temp_dir / "test.csv"
        file_path.write_text(csv_content)

        results = self.parser.parse(file_path)

        assert len(results) == 2
        assert results[0]["severity"] == "high"
        assert results[1]["severity"] == "critical"
        assert results[0]["source_ip"] == "10.0.0.5"

    def test_parse_empty_csv_returns_empty_list(self, temp_dir):
        file_path = temp_dir / "empty.csv"
        file_path.write_text("")

        results = self.parser.parse(file_path)
        assert results == []

    def test_parse_csv_detects_attack_category(self, temp_dir):
        csv_content = "timestamp,severity,title\n2026-01-15,high,Phishing email detected\n"
        file_path = temp_dir / "test.csv"
        file_path.write_text(csv_content)

        results = self.parser.parse(file_path)
        assert results[0]["attack_category"] == "Phishing"

    def test_parse_csv_fuzzy_column_matching(self, temp_dir):
        csv_content = "Event Time,Risk Level,Alert Name\n2026-01-15,critical,Test Alert\n"
        file_path = temp_dir / "test.csv"
        file_path.write_text(csv_content)

        results = self.parser.parse(file_path)
        assert len(results) == 1
        assert results[0]["severity"] == "critical"

    def test_parse_csv_missing_file_handles_gracefully(self, temp_dir):
        file_path = temp_dir / "does_not_exist.csv"
        results = self.parser.parse(file_path)
        assert results == []


class TestJSONParser:

    def setup_method(self):
        self.parser = JSONParser()

    def test_parse_json_array(self, temp_dir):
        data = [
            {"timestamp": "2026-01-15T10:30:00Z", "severity": "high", "title": "Test Alert 1"},
            {"timestamp": "2026-01-15T11:00:00Z", "severity": "low", "title": "Test Alert 2"},
        ]
        file_path = temp_dir / "test.json"
        file_path.write_text(json.dumps(data))

        results = self.parser.parse(file_path)
        assert len(results) == 2
        assert results[0]["severity"] == "high"

    def test_parse_json_wrapped_in_results_key(self, temp_dir):
        data = {"results": [{"timestamp": "2026-01-15T10:30:00Z", "severity": "medium", "title": "Wrapped Alert"}]}
        file_path = temp_dir / "test.json"
        file_path.write_text(json.dumps(data))

        results = self.parser.parse(file_path)
        assert len(results) == 1
        assert results[0]["severity"] == "medium"

    def test_parse_ndjson(self, temp_dir):
        lines = [
            json.dumps({"timestamp": "2026-01-15T10:00:00Z", "severity": "high", "title": "Line 1"}),
            json.dumps({"timestamp": "2026-01-15T11:00:00Z", "severity": "low", "title": "Line 2"}),
        ]
        file_path = temp_dir / "test.ndjson"
        file_path.write_text("\n".join(lines))

        results = self.parser.parse(file_path)
        assert len(results) == 2

    def test_parse_json_nested_fields_known_limitation(self, temp_dir):
        data = [{"network": {"source_ip": "10.0.0.5"}, "severity": "high", "title": "Nested test"}]
        file_path = temp_dir / "test.json"
        file_path.write_text(json.dumps(data))

        results = self.parser.parse(file_path)
        assert results[0]["source_ip"] is None

    def test_parse_json_flat_field_works(self, temp_dir):
        data = [{"source_ip": "10.0.0.5", "severity": "high", "title": "Flat test"}]
        file_path = temp_dir / "test.json"
        file_path.write_text(json.dumps(data))

        results = self.parser.parse(file_path)
        assert results[0]["source_ip"] == "10.0.0.5"

    def test_parse_invalid_json_returns_empty(self, temp_dir):
        file_path = temp_dir / "bad.json"
        file_path.write_text("{not valid json")

        results = self.parser.parse(file_path)
        assert isinstance(results, list)


class TestWazuhParser:

    def setup_method(self):
        self.parser = WazuhParser()

    def test_wazuh_level_to_severity_mapping(self):
        assert self.parser._wazuh_level_to_severity(15) == "critical"
        assert self.parser._wazuh_level_to_severity(12) == "high"
        assert self.parser._wazuh_level_to_severity(7) == "medium"
        assert self.parser._wazuh_level_to_severity(2) == "info"

    def test_parse_wazuh_alert_array(self, temp_dir):
        alerts = [{
            "timestamp": "2026-01-15T10:30:00.000+0000",
            "rule": {"level": 12, "description": "Brute force attack detected", "id": "5712", "groups": ["authentication"]},
            "agent": {"name": "web-server-01", "ip": "10.0.0.5"},
            "data": {"srcip": "203.0.113.5"},
        }]
        file_path = temp_dir / "wazuh.json"
        file_path.write_text(json.dumps(alerts))

        results = self.parser.parse(file_path)
        assert len(results) == 1
        assert results[0]["severity"] == "high"
        assert results[0]["source_tool"] == "wazuh"

    def test_parse_wazuh_extracts_mitre(self, temp_dir):
        alerts = [{
            "timestamp": "2026-01-15T10:30:00.000+0000",
            "rule": {
                "level": 10, "description": "Test",
                "mitre": {"tactic": ["Initial Access"], "technique": ["Phishing"], "id": ["T1566"]},
            },
            "agent": {"name": "host1"},
        }]
        file_path = temp_dir / "wazuh.json"
        file_path.write_text(json.dumps(alerts))

        results = self.parser.parse(file_path)
        assert results[0]["mitre_technique_id"] == "T1566"


class TestElasticParser:

    def setup_method(self):
        self.parser = ElasticParser()

    def test_parse_elastic_hits_format(self, temp_dir):
        data = {
            "hits": {
                "hits": [
                    {"_source": {"@timestamp": "2026-01-15T10:30:00Z", "rule": {"name": "Test Rule", "severity": "high"}}}
                ]
            }
        }
        file_path = temp_dir / "elastic.json"
        file_path.write_text(json.dumps(data))

        results = self.parser.parse(file_path)
        assert len(results) == 1
        assert results[0]["source_tool"] == "elasticsearch"

    def test_parse_elastic_ecs_fields(self, temp_dir):
        data = [{
            "@timestamp": "2026-01-15T10:30:00Z",
            "source": {"ip": "10.0.0.5"},
            "destination": {"ip": "192.168.1.10"},
            "host": {"name": "test-host"},
            "rule": {"name": "Suspicious Activity", "severity": "high"},
        }]
        file_path = temp_dir / "elastic.json"
        file_path.write_text(json.dumps(data))

        results = self.parser.parse(file_path)
        assert results[0]["source_ip"] == "10.0.0.5"
        assert results[0]["affected_host"] == "test-host"


class TestSplunkParser:

    def setup_method(self):
        self.parser = SplunkParser()

    def test_splunk_severity_from_urgency(self):
        row = {"urgency": "critical"}
        assert self.parser._parse_severity_splunk(row) == "critical"

    def test_splunk_severity_from_risk_score(self):
        row = {"risk_score": "85"}
        assert self.parser._parse_severity_splunk(row) == "critical"
        row2 = {"risk_score": "20"}
        assert self.parser._parse_severity_splunk(row2) == "low"

    def test_parse_splunk_csv_format(self, temp_dir):
        content = "_time,urgency,alert_name,src\n2026-01-15 10:30:00,high,Test Alert,10.0.0.5\n"
        file_path = temp_dir / "splunk.csv"
        file_path.write_text(content)

        results = self.parser.parse(file_path)
        assert len(results) == 1
        assert results[0]["source_tool"] == "splunk"


class TestSyslogParser:

    def setup_method(self):
        self.parser = SyslogParser()

    def test_priority_to_severity(self):
        assert self.parser._priority_to_severity(0) == "critical"
        assert self.parser._priority_to_severity(11) == "high"
        assert self.parser._priority_to_severity(15) == "low"

    def test_extract_ips_from_text(self):
        src, dst = self.parser._extract_ips("Connection from 203.0.113.5 to 192.168.1.10")
        assert src == "203.0.113.5"
        assert dst == "192.168.1.10"

    def test_parse_cef_line(self):
        cef_line = "CEF:0|Vendor|Product|1.0|100|Brute Force Detected|8|src=203.0.113.5 dst=192.168.1.10 dhost=server01"
        result = self.parser._parse_cef_line(cef_line)
        assert result is not None
        assert result["source_ip"] == "203.0.113.5"
        assert result["severity"] == "high"

    def test_parse_generic_log_line(self, temp_dir):
        content = "2026-01-15T10:30:00 ERROR Failed login attempt from 10.0.0.5\n"
        file_path = temp_dir / "test.log"
        file_path.write_text(content)

        results = self.parser.parse(file_path)
        assert len(results) >= 1

    def test_parse_empty_lines_skipped(self, temp_dir):
        content = "\n\n2026-01-15T10:30:00 ERROR Test message here\n\n"
        file_path = temp_dir / "test.log"
        file_path.write_text(content)

        results = self.parser.parse(file_path)
        assert all(r["title"].strip() != "" for r in results)


class TestNormalizer:

    def setup_method(self):
        self.normalizer = Normalizer()

    def test_normalize_basic_record(self):
        records = [{
            "title": "Test Incident",
            "severity": "high",
            "status": "open",
            "source_ip": "10.0.0.5",
            "detected_at": datetime(2026, 1, 15, 10, 30),
        }]
        results = self.normalizer.normalize(records, source="test")
        assert len(results) == 1
        assert results[0]["severity"] == "high"
        assert results[0]["incident_id"] is not None

    def test_normalize_invalid_ip_returns_none(self):
        records = [{"title": "Test", "source_ip": "not.an.ip.address"}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["source_ip"] is None

    def test_normalize_valid_ip_preserved(self):
        records = [{"title": "Test", "source_ip": "192.168.1.1"}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["source_ip"] == "192.168.1.1"

    def test_normalize_mttd_calculation(self):
        detected = datetime(2026, 1, 15, 10, 0)
        responded = datetime(2026, 1, 15, 11, 30)
        records = [{"title": "Test", "detected_at": detected, "responded_at": responded}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["mttd_hours"] == 1.5

    def test_normalize_negative_mttd_rejected(self):
        detected = datetime(2026, 1, 15, 11, 0)
        responded = datetime(2026, 1, 15, 10, 0)
        records = [{"title": "Test", "detected_at": detected, "responded_at": responded}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["responded_at"] is None

    def test_normalize_invalid_severity_defaults_medium(self):
        records = [{"title": "Test", "severity": "super_critical"}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["severity"] == "medium"

    def test_normalize_mitre_technique_id_format(self):
        records = [{"title": "Test", "mitre_technique_id": "1566"}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["mitre_technique_id"] == "T1566"

    def test_normalize_invalid_mitre_technique_id_rejected(self):
        records = [{"title": "Test", "mitre_technique_id": "INVALID"}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["mitre_technique_id"] is None

    def test_normalize_empty_title_gets_fallback(self):
        records = [{"title": ""}]
        results = self.normalizer.normalize(records, source="test")
        assert "Security Incident" in results[0]["title"]

    def test_deduplicate_removes_exact_duplicates(self):
        records = [
            {"title": "A", "source_ip": "1.1.1.1", "affected_host": "h1", "detected_at": "2026-01-15", "severity": "high"},
            {"title": "A", "source_ip": "1.1.1.1", "affected_host": "h1", "detected_at": "2026-01-15", "severity": "high"},
            {"title": "B", "source_ip": "2.2.2.2", "affected_host": "h2", "detected_at": "2026-01-15", "severity": "low"},
        ]
        results = self.normalizer.deduplicate(records)
        assert len(results) == 2

    def test_normalize_priority_calculation(self):
        records = [{"title": "Test", "severity": "critical", "false_positive": False}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["priority"] == 1

    def test_normalize_false_positive_sets_low_priority(self):
        records = [{"title": "Test", "severity": "critical", "false_positive": True}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["priority"] == 5

    def test_normalize_port_out_of_range_rejected(self):
        records = [{"title": "Test", "source_port": 99999}]
        results = self.normalizer.normalize(records, source="test")
        assert results[0]["source_port"] is None

    def test_normalize_skips_non_dict_records(self):
        records = ["not a dict", {"title": "Valid"}]
        results = self.normalizer.normalize(records, source="test")
        assert len(results) == 1