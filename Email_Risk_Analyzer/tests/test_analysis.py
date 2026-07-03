"""
test_analysis.py
=================
Unit tests for the EmailAnalyzer orchestration layer.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from analysis import EmailAnalyzer, SAMPLE_PHISHING_EMAIL  # noqa: E402


class TestEmailAnalyzer:
    def setup_method(self):
        self.analyzer = EmailAnalyzer()

    def test_analyze_returns_required_keys(self):
        result = self.analyzer.analyze_email("Hello, how are you?")
        required_keys = {
            "report_id", "timestamp", "subject", "sender", "score", "verdict",
            "confidence", "findings", "threat_count", "recommendations",
            "links", "link_count", "highlighted_terms", "word_count",
            "char_count", "category_breakdown", "severity_breakdown",
            "raw_text_preview", "raw_text",
        }
        assert required_keys.issubset(result.keys())

    def test_report_id_is_unique_across_calls(self):
        r1 = self.analyzer.analyze_email("Test email one")
        r2 = self.analyzer.analyze_email("Test email two")
        assert r1["report_id"] != r2["report_id"]

    def test_sample_phishing_email_flagged_high_risk(self):
        result = self.analyzer.analyze_email(SAMPLE_PHISHING_EMAIL)
        assert result["verdict"] in ("Suspicious", "High Risk")
        assert result["score"] > 30
        assert result["threat_count"] > 0

    def test_sender_extraction(self):
        text = "From: alerts@bank-secure.com\nSubject: Test\n\nHello"
        result = self.analyzer.analyze_email(text)
        assert "alerts@bank-secure.com" in result["sender"]

    def test_subject_extraction(self):
        text = "From: a@b.com\nSubject: Important Update\n\nBody text here."
        result = self.analyzer.analyze_email(text)
        assert "Important Update" in result["subject"]

    def test_empty_email_defaults_gracefully(self):
        result = self.analyzer.analyze_email("")
        assert result["sender"] == "(No sender detected)"
        assert result["subject"] == "(No subject detected)"
        assert result["verdict"] == "Safe"

    def test_link_extraction(self):
        text = "Visit http://example.com and http://bit.ly/xyz for more info."
        result = self.analyzer.analyze_email(text)
        assert result["link_count"] == 2
        domains = [link["domain"] for link in result["links"]]
        assert any("bit.ly" in d for d in domains)

    def test_html_email_is_cleaned(self):
        html_email = "<html><body><p>Hello <b>there</b>, this is a test.</p></body></html>"
        result = self.analyzer.analyze_email(html_email)
        assert "<html>" not in result["raw_text_preview"]
        assert "Hello" in result["raw_text_preview"]
