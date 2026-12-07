
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from src.ioc_analyzer import analyze_logs


class TestIOCAnalyzer(unittest.TestCase):

    def test_known_ip_generates_finding(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            log_file = temp / "security_logs.csv"
            ioc_file = temp / "known_iocs.csv"

            log_file.write_text(
                "timestamp,source_ip,destination,event\n"
                "2026-12-01T08:00:00,198.51.100.25,example.com,Connection\n",
                encoding="utf-8"
            )

            ioc_file.write_text(
                "indicator,type,severity\n"
                "198.51.100.25,ip,high\n",
                encoding="utf-8"
            )

            with patch("src.ioc_analyzer.LOG_FILE", log_file), \
                 patch("src.ioc_analyzer.IOC_FILE", ioc_file):

                findings, _ = analyze_logs()

            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "HIGH")

    def test_known_domain_generates_finding(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            log_file = temp / "security_logs.csv"
            ioc_file = temp / "known_iocs.csv"

            log_file.write_text(
                "timestamp,source_ip,destination,event\n"
                "2026-12-01T08:00:00,192.0.2.10,malicious-example.com,DNS Query\n",
                encoding="utf-8"
            )

            ioc_file.write_text(
                "indicator,type,severity\n"
                "malicious-example.com,domain,high\n",
                encoding="utf-8"
            )

            with patch("src.ioc_analyzer.LOG_FILE", log_file), \
                 patch("src.ioc_analyzer.IOC_FILE", ioc_file):

                findings, _ = analyze_logs()

            self.assertEqual(len(findings), 1)
            self.assertIn("malicious-example.com", findings[0]["details"])

    def test_clean_event_generates_no_finding(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            log_file = temp / "security_logs.csv"
            ioc_file = temp / "known_iocs.csv"

            log_file.write_text(
                "timestamp,source_ip,destination,event\n"
                "2026-12-01T08:00:00,192.0.2.10,example.com,HTTPS Connection\n",
                encoding="utf-8"
            )

            ioc_file.write_text(
                "indicator,type,severity\n",
                encoding="utf-8"
            )

            with patch("src.ioc_analyzer.LOG_FILE", log_file), \
                 patch("src.ioc_analyzer.IOC_FILE", ioc_file):

                findings, _ = analyze_logs()

            self.assertEqual(len(findings), 0)



    def test_case_insensitive_domain_matching(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            log_file = temp / "security_logs.csv"
            ioc_file = temp / "known_iocs.csv"

            log_file.write_text(
                "timestamp,source_ip,destination,event\n"
                "2026-12-01T08:00:00,192.0.2.10,MALICIOUS-EXAMPLE.COM,DNS Query\n",
                encoding="utf-8"
            )

            ioc_file.write_text(
                "indicator,type,severity\n"
                "malicious-example.com,domain,high\n",
                encoding="utf-8"
            )

            with patch("src.ioc_analyzer.LOG_FILE", log_file), \
                 patch("src.ioc_analyzer.IOC_FILE", ioc_file):

                findings, _ = analyze_logs()

            self.assertEqual(len(findings), 1)
            self.assertIn(
                "MALICIOUS-EXAMPLE.COM",
                findings[0]["details"]
            )

    def test_medium_severity_ioc(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            log_file = temp / "security_logs.csv"
            ioc_file = temp / "known_iocs.csv"

            log_file.write_text(
                "timestamp,source_ip,destination,event\n"
                "2026-12-01T08:00:00,192.0.2.10,phishing-example.net,DNS Query\n",
                encoding="utf-8"
            )

            ioc_file.write_text(
                "indicator,type,severity\n"
                "phishing-example.net,domain,medium\n",
                encoding="utf-8"
            )

            with patch("src.ioc_analyzer.LOG_FILE", log_file), \
                 patch("src.ioc_analyzer.IOC_FILE", ioc_file):

                findings, _ = analyze_logs()

            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "MEDIUM")

if __name__ == "__main__":
    unittest.main()
