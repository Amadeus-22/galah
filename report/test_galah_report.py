"""Tests for galah's Markdown presenter: assertions are about rendering only,
never pass/fail logic (the Go side owns that). Stdlib unittest, to match the
project's zero-dependency ethos: run with `python3 -m unittest`."""
import unittest

import galah_report as gr


def summary(**over):
    base = {"target": "https://x", "total": 0, "counts": {}, "failed": False, "findings": []}
    base.update(over)
    return base


class TestGalahReport(unittest.TestCase):
    def test_pass_and_fail_header(self):
        self.assertIn("✅", gr.render_markdown(summary()))
        self.assertIn("FAIL", gr.render_markdown(summary(failed=True)))

    def test_clean_target_has_no_table(self):
        md = gr.render_markdown(summary())
        self.assertIn("No exposures found", md)

    def test_tally_ordered_and_findings_escaped(self):
        s = summary(total=2, counts={"low": 1, "high": 1}, findings=[
            {"severity": "high", "probe": "tls", "title": "weak | v", "detail": "TLS 1.0"},
            {"severity": "low", "probe": "headers", "title": "no CSP", "detail": ""},
        ])
        md = gr.render_markdown(s)
        self.assertLess(md.index("high"), md.index("low"))   # severity order
        self.assertIn("weak \\| v", md)                      # pipe escaped
        self.assertIn("TLS 1.0", md)

    def test_ordered_severities_drops_zeros_and_appends_unknown(self):
        self.assertEqual(gr.ordered_severities({"unknown": 1, "high": 2, "low": 0}),
                         ["high", "unknown"])

    def test_errors_rendered(self):
        md = gr.render_markdown(summary(errors={"tls": "connection refused"}))
        self.assertIn("could not run", md)
        self.assertIn("connection refused", md)


if __name__ == "__main__":
    unittest.main()
