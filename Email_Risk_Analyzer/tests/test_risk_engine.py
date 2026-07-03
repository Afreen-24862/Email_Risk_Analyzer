"""
test_risk_engine.py
====================
Unit tests for the core rule-based detection engine.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from risk_engine import RiskEngine, get_recommendations  # noqa: E402


class TestRiskEngineSafeEmail:
    def test_clean_email_scores_low(self):
        engine = RiskEngine()
        text = (
            "Hi Sarah,\n\nThanks for sending over the quarterly report yesterday. "
            "I reviewed it and everything looks good. Let's catch up next week "
            "to discuss the roadmap.\n\nBest,\nJohn"
        )
        result = engine.analyze(text, sender="john@company.com")
        assert result["score"] <= 30
        assert result["verdict"] == "Safe"

    def test_clean_email_has_no_findings(self):
        engine = RiskEngine()
        result = engine.analyze("Let's meet for coffee tomorrow at 10am.", sender="")
        assert result["findings"] == []


class TestRiskEngineThreatDetection:
    def test_urgency_language_detected(self):
        engine = RiskEngine()
        result = engine.analyze("URGENT: act now, this is your final notice!", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Urgency & Pressure Tactics" in categories

    def test_credential_theft_detected(self):
        engine = RiskEngine()
        result = engine.analyze("Please confirm your password and enter your OTP code now.", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Credential / OTP Theft Attempt" in categories

    def test_prize_scam_detected(self):
        engine = RiskEngine()
        result = engine.analyze("Congratulations! You have won a free gift card worth $500.", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Lottery / Prize / Gift Card Scam" in categories

    def test_financial_request_detected(self):
        engine = RiskEngine()
        result = engine.analyze("Please wire transfer funds via bitcoin immediately, invoice attached.", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Financial / Payment Scam" in categories

    def test_ceo_fraud_detected(self):
        engine = RiskEngine()
        result = engine.analyze(
            "Are you available? I need you to purchase gift cards, keep this between us.",
            sender="",
        )
        categories = [f["category"] for f in result["findings"]]
        assert "CEO Fraud / Business Email Compromise (BEC)" in categories

    def test_shortened_url_detected(self):
        engine = RiskEngine()
        result = engine.analyze("Click here: http://bit.ly/verify-now", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Shortened / Obfuscated URLs" in categories

    def test_typosquat_domain_detected(self):
        engine = RiskEngine()
        result = engine.analyze("Verify at http://paypa1-secure.tk/login", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Possible Brand Impersonation / Typosquatting" in categories

    def test_excessive_caps_detected(self):
        engine = RiskEngine()
        result = engine.analyze(
            "YOUR ACCOUNT HAS BEEN SUSPENDED IMMEDIATELY CONTACT SUPPORT NOW OR LOSE ACCESS",
            sender="",
        )
        categories = [f["category"] for f in result["findings"]]
        assert "Excessive Capitalization" in categories

    def test_excessive_punctuation_detected(self):
        engine = RiskEngine()
        result = engine.analyze("Act now!!! Final notice!!! Don't miss out!!!", sender="")
        categories = [f["category"] for f in result["findings"]]
        assert "Excessive Punctuation" in categories


class TestRiskScoring:
    def test_score_never_exceeds_100(self):
        engine = RiskEngine()
        text = (
            "URGENT!!! Your account suspended immediately. Verify your password and OTP now. "
            "You have won a lottery gift card! Wire transfer bitcoin payment to claim. "
            "Click http://bit.ly/verify http://tinyurl.com/x http://paypa1-alert.tk/login "
            "http://ow.ly/y ACCOUNT SUSPENDED FINAL NOTICE CONFIDENTIAL 1234567890"
        )
        result = engine.analyze(text, sender="")
        assert 0 <= result["score"] <= 100

    def test_verdict_thresholds(self):
        engine = RiskEngine()
        assert engine._score_to_verdict(0) == "Safe"
        assert engine._score_to_verdict(30) == "Safe"
        assert engine._score_to_verdict(31) == "Suspicious"
        assert engine._score_to_verdict(60) == "Suspicious"
        assert engine._score_to_verdict(61) == "High Risk"
        assert engine._score_to_verdict(100) == "High Risk"

    def test_high_risk_email_flagged_correctly(self):
        engine = RiskEngine()
        text = (
            "URGENT: Your account has been suspended! Verify your password and login "
            "credentials immediately by clicking http://bit.ly/verify-paypa1-now. "
            "You have also won a free gift card. Please confirm your bank account number "
            "and CVV. FINAL NOTICE!!!"
        )
        result = engine.analyze(text, sender="")
        assert result["verdict"] == "High Risk"
        assert result["score"] >= 61


class TestConfidence:
    def test_confidence_within_bounds(self):
        engine = RiskEngine()
        result = engine.analyze("Hello, just checking in.", sender="")
        assert 0 <= result["confidence"] <= 100

    def test_safe_email_has_high_confidence(self):
        engine = RiskEngine()
        result = engine.analyze("Lunch tomorrow?", sender="")
        assert result["confidence"] >= 90


class TestRecommendations:
    def test_safe_verdict_has_generic_recommendations(self):
        recs = get_recommendations("Safe", [])
        assert len(recs) >= 1

    def test_high_risk_recommends_deletion(self):
        recs = get_recommendations("High Risk", [{"category": "Credential / OTP Theft Attempt"}])
        assert any("delete" in r.lower() for r in recs)

    def test_recommendations_are_deduplicated(self):
        findings = [
            {"category": "Credential / OTP Theft Attempt"},
            {"category": "Credential / OTP Theft Attempt"},
        ]
        recs = get_recommendations("Suspicious", findings)
        assert len(recs) == len(set(recs))
