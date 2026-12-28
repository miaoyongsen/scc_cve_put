import unittest

from app.scan_csv import csv_field, csv_rows
from app.scan_dedup import HISTORY, report_fields


class ScanCsvTests(unittest.TestCase):
    def test_chinese_encodings_and_multiline(self):
        for delimiter in (",", ";", "\t"):
            content = delimiter.join(HISTORY) + '\r\n"中文,扫描\n结果"' + delimiter + "High\r\n"
            for encoding in ("utf-8", "utf-8-sig", "utf-16", "gbk", "gb18030"):
                header, row = csv_rows(content.encode(encoding))
                self.assertEqual(header, list(HISTORY))
                self.assertEqual(row, ["中文,扫描\n结果", "High"])

    def test_old_nessus_columns(self):
        result = report_fields({"漏扫月份": "2026-12", "Affected Ports": "443",
                                "Recommendation": "Upgrade", "Plugin Output": "Result", "Team": "A"})
        self.assertEqual(tuple(result), HISTORY)
        self.assertEqual(result["Scan Date"], "2026-12")
        self.assertEqual(result["Port"], "443")
        self.assertEqual(result["Advice"], "Upgrade")
        self.assertEqual(result["Raw Scan Result"], "Result")
        self.assertEqual(result["Region"], "A")
        self.assertEqual(report_fields({"Region": " ", "Team": "B"})["Region"], "B")
        self.assertEqual(report_fields({"Region": "C", "Team": "B"})["Region"], "C")

    def test_csv_formula(self):
        self.assertEqual(csv_field("=1+1"), "'=1+1")
