import unittest

from app.scan_dates import scan_date
from app.scan_dedup import report_fields


class ScanDateTests(unittest.TestCase):
    def test_month_day_uses_selected_year(self):
        for value in ("2/9", "02-09", "2月9日", "02.09", "02/09 12:30:00"):
            self.assertEqual(scan_date(value, "2026"), "2026-02")

    def test_full_date_keeps_own_year(self):
        for value in ("2025-12", "2025/12/14", "2025年12月14日", "12/14/2025"):
            self.assertEqual(scan_date(value, "2026"), "2025-12")

    def test_invalid_or_missing_year(self):
        for value, year in (("2/29", "2026"), ("12/14", ""), ("13/10", "2026")):
            with self.assertRaises(ValueError):
                scan_date(value, year)
        self.assertEqual(scan_date("2/29", "2024"), "2024-02")

    def test_existing_records(self):
        self.assertEqual(report_fields({"Scan Date": "2026-12-14"})["Scan Date"], "2026-12")

    def test_csv_date_formats(self):
        for token in ("14-Dec", "Dec 14", "14 December 2026", "12/14/26", "14/12/2026",
                      "Dec 14, 2026", "12／14", "20261214", "202612", "12/2026",
                      "2026-12-14T00:00:00Z", "12月 14日", "Dec-2026", "12/14/2026 0:00"):
            with self.subTest(token=token):
                self.assertEqual(scan_date(token, "2026"), "2026-12")
        self.assertEqual(scan_date("45292"), "2024-01")

    def test_tracker_month_vs_day(self):
        self.assertEqual(scan_date("Nov-24", "2026"), "2026-11")
        self.assertEqual(scan_date("Nov-24", month_year=True), "2024-11")
        self.assertEqual(scan_date("Jan-25", month_year=True), "2025-01")
        self.assertEqual(scan_date("2026-11-24", month_year=True), "2026-11")
