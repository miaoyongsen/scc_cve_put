import unittest
from app.scan_dedup import analyze


def finding(host="app.example", port="443", fixed="9.0.9", cve="CVE-2026-1000"):
    return {"漏扫月份": "2026-12", "Affected Hosts": host, "Affected Ports": port,
            "Finding Name": "Apache Tomcat < " + fixed, "Severity": "High", "CVE": cve,
            "Plugin Output": "URL : https://192.0.2.1/\nInstalled version : 9.0.1\nFixed version : " + fixed}


class ScanDedupTests(unittest.TestCase):
    def test_separate_targets(self):
        rows = [finding(), finding("another.example"), finding("192.0.2.1"), finding(port="80")]
        result = analyze(enumerate(rows), [], True)
        self.assertEqual(len(result["保留"]), 4)
        previous = [("2026-11", result["保留"][0])]
        result = analyze(enumerate(rows), previous, True)
        self.assertEqual(len(result["历史排除"]), 1)
        self.assertEqual(len(result["保留"]), 3)

    def test_merge_numeric_and_preserve_highest_severity(self):
        lower = dict(finding(), Severity="Critical")
        higher = finding(fixed="9.0.12", cve="CVE-2026-1001")
        result = analyze(enumerate([lower, higher]), [], True)
        row, = result["保留"]
        self.assertEqual(row["修复版本"], "9.0.12")
        self.assertEqual(row["Severity"], "Critical")
        self.assertEqual(row["CVE"], "CVE-2026-1000, CVE-2026-1001")
        self.assertEqual(len(result["版本合并"]), 1)
        self.assertEqual(len(analyze(enumerate([lower, higher]), [], False)["保留"]), 2)

    def test_partial_history(self):
        old = analyze([(1, finding())], [], True)["保留"][0]
        row = finding("APP.EXAMPLE", cve="CVE-2026-1000 / CVE-2026-2000")
        result = analyze([(2, row)], [("2026-11", old)], True)
        self.assertEqual(result["保留"][0]["CVE"], "CVE-2026-2000")

    def test_distinct_product_branch_and_unparsed(self):
        rows = [finding(), finding(fixed="9.1.1"), dict(finding(), **{"Plugin Output": ""}),
                dict(finding(), **{"Finding Name": "Other Product < 9.0.9"})]
        self.assertEqual(len(analyze(enumerate(rows), [], True)["保留"]), 4)

    def test_no_cve(self):
        old = analyze([(1, finding(cve=""))], [], True)["保留"][0]
        result = analyze([(2, finding(cve=""))], [("2026-11", old)], True)
        self.assertEqual(len(result["历史排除"]), 1)

    def test_merged_names_survive_archive(self):
        rows = [finding(cve=""), finding(cve="", fixed="9.0.10")]
        best, = analyze(enumerate(rows), [], True)["保留"]
        self.assertEqual(best["CVE"], "")
        result = analyze(enumerate(rows), [("2026-11", best)], True)
        self.assertEqual(len(result["历史排除"]), 2)

    def test_blank_port_history_is_not_a_wildcard(self):
        rows = [finding(port=""), finding(port="443"), finding(port="0")]
        old = analyze([(1, rows[0])], [], True)["保留"][0]
        result = analyze(enumerate(rows), [("2024-11", old)], True)
        self.assertEqual([r["Port"] for r in result["历史排除"]], ["", ""])
        self.assertEqual([r["Port"] for r in result["保留"]], ["443"])
        result = analyze([(1, rows[0])], [("2024-11", dict(old, Port="443"))], True)
        self.assertEqual(len(result["保留"]), 1)

    def test_blank_port_does_not_merge_unverified_services(self):
        rows = [finding(port=""), finding(port="", fixed="9.0.12")]
        self.assertEqual(len(analyze(enumerate(rows), [], True)["保留"]), 2)

    def test_history_scope(self):
        from app.scan_dedup import history_scope
        for host in ("10.0.0.1", "172.16.0.1", "172.24.105.71", "172.31.255.255",
                     "192.168.0.1", "fd00::1", "::ffff:192.168.1.1"):
            self.assertEqual(history_scope(host), "内网", host)
        for host in ("172.15.255.255", "172.32.0.1", "8.8.8.8", "10.1.1.1.example", "intranet.local"):
            self.assertEqual(history_scope(host), "外网", host)

    def test_split_ports(self):
        from app.scan_dedup import split_ports
        for raw in ("1433; 57592", "1433,57592", " 1433，57592；1433; "):
            self.assertEqual(split_ports(raw), ["1433", "57592"])
        self.assertEqual(split_ports("1433; 57592,443,53/udp"), ["1433", "57592", "443", "53/udp"])
        self.assertEqual(split_ports(""), [""])
        self.assertEqual(split_ports(0), [""])
        self.assertEqual(split_ports(" 0;0 "), [""])
        self.assertEqual(split_ports("0,1433;57592,0"), ["1433", "57592"])
        with self.assertRaises(ValueError):
            split_ports("1433;invalid")
