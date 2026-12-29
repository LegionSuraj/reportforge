import unittest
from pathlib import Path

from reportforge.core import load, sort_findings, summary
from reportforge.cvss import base_score
from reportforge.render import html

SAMPLE = Path(__file__).parent.parent / "examples" / "findings.csv"


class ReportForgeTests(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)

    def test_bad_vector(self):
        with self.assertRaises(ValueError):
            base_score("CVSS:3.1/AV:X")

    def test_sort_and_summary(self):
        findings = load(SAMPLE)
        self.assertEqual(sort_findings(findings)[0]["severity"], "Critical")
        self.assertEqual(sum(summary(findings).values()), 3)

    def test_html_is_escaped(self):
        findings = load(SAMPLE)
        findings[0]["title"] = "<script>alert(1)</script>"
        self.assertNotIn("<script>", html(findings, "Test"))


if __name__ == "__main__":
    unittest.main()
