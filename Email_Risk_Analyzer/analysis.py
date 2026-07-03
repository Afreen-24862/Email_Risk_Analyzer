"""
analysis.py
===========
High-level orchestration layer that takes raw email input from the user,
parses it (plain text or HTML), extracts structured entities (links,
addresses, domains), runs the RiskEngine, and assembles a complete,
UI-ready analysis result.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from risk_engine import RiskEngine, get_recommendations, URL_PATTERN
from utils import generate_report_id, safe_str, truncate_text

try:
    import tldextract
except ImportError:  # pragma: no cover
    tldextract = None


class EmailAnalyzer:
    """Parses raw email content and produces a complete risk analysis."""

    def __init__(self) -> None:
        self.engine = RiskEngine()

    # ------------------------------------------------------------------ #
    def _clean_input(self, raw_text: str) -> str:
        """Strip HTML tags if the input looks like HTML, otherwise return as-is."""
        raw_text = raw_text or ""
        if "<html" in raw_text.lower() or "<body" in raw_text.lower() or "<div" in raw_text.lower():
            soup = BeautifulSoup(raw_text, "html.parser")
            return soup.get_text(separator=" ")
        return raw_text

    def _extract_links_detail(self, text: str) -> List[Dict[str, str]]:
        """Extract and classify all URLs found in the email body."""
        urls = URL_PATTERN.findall(text)
        details = []
        for url in urls:
            domain = self._domain_of(url)
            details.append({
                "url": url,
                "domain": domain,
                "is_shortened": any(s in domain for s in
                                     ["bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly", "is.gd",
                                      "buff.ly", "cutt.ly", "rb.gy", "tiny.cc"]),
            })
        return details

    @staticmethod
    def _domain_of(url: str) -> str:
        if tldextract:
            ext = tldextract.extract(url)
            return ".".join(part for part in [ext.domain, ext.suffix] if part).lower()
        parsed = urlparse(url if "//" in url else f"//{url}")
        return (parsed.netloc or "").lower()

    def _extract_sender(self, text: str) -> str:
        """Best-effort extraction of a 'From:' address from pasted email content."""
        match = re.search(r"from\s*:\s*([^\n<]+<)?([\w.+-]+@[\w.-]+\.\w+)", text, re.IGNORECASE)
        if match:
            return match.group(2)
        # fallback: first email address anywhere in the text
        any_email = re.search(r"[\w.+-]+@[\w.-]+\.\w+", text)
        return any_email.group(0) if any_email else ""

    def _extract_subject(self, text: str) -> str:
        match = re.search(r"subject\s*:\s*(.+)", text, re.IGNORECASE)
        if match:
            return truncate_text(match.group(1).strip(), 120)
        return ""

    def _highlight_terms(self, text: str, findings: List[dict]) -> List[str]:
        """Collect a flat, de-duplicated list of suspicious words/phrases for UI highlighting."""
        terms = set()
        for f in findings:
            for e in f.get("evidence", []):
                # skip evidence that's just a count/summary, not a literal phrase
                if any(ch.isdigit() for ch in e) and "link" in e.lower():
                    continue
                if len(e) <= 60:
                    terms.add(e)
        return sorted(terms, key=len, reverse=True)

    # ------------------------------------------------------------------ #
    def analyze_email(self, raw_text: str) -> Dict[str, Any]:
        """
        Full analysis pipeline: clean input -> extract metadata -> run
        the risk engine -> assemble the final result dictionary.
        """
        cleaned_text = self._clean_input(raw_text)
        sender = self._extract_sender(raw_text)
        subject = self._extract_subject(raw_text)

        engine_result = self.engine.analyze(cleaned_text, sender=sender)
        recommendations = get_recommendations(engine_result["verdict"], engine_result["findings"])
        links_detail = self._extract_links_detail(raw_text)
        highlighted_terms = self._highlight_terms(cleaned_text, engine_result["findings"])

        word_count = len(cleaned_text.split())
        category_counter = Counter(f["category"] for f in engine_result["findings"])

        result = {
            "report_id": generate_report_id(),
            "timestamp": datetime.now().isoformat(),
            "subject": subject or "(No subject detected)",
            "sender": sender or "(No sender detected)",
            "score": engine_result["score"],
            "verdict": engine_result["verdict"],
            "confidence": engine_result["confidence"],
            "findings": engine_result["findings"],
            "threat_count": len(engine_result["findings"]),
            "recommendations": recommendations,
            "links": links_detail,
            "link_count": len(links_detail),
            "highlighted_terms": highlighted_terms,
            "word_count": word_count,
            "char_count": len(raw_text),
            "category_breakdown": dict(category_counter),
            "severity_breakdown": dict(Counter(f["severity"] for f in engine_result["findings"])),
            "raw_text_preview": truncate_text(cleaned_text, 400),
            "raw_text": raw_text,
        }
        return result


SAMPLE_PHISHING_EMAIL = """From: security-alert@paypa1-secure.com
Subject: URGENT: Your Account Has Been Suspended - Immediate Action Required!!!

Dear Valued Customer,

We have detected UNUSUAL ACTIVITY on your account. Your account has been suspended
and will be permanently closed within 24 hours unless you verify your identity
immediately.

To avoid permanent suspension, please click the link below and confirm your
password and login credentials right away:

http://bit.ly/verify-account-now2024

Failure to verify your account immediately will result in permanent loss of access.
This is your FINAL NOTICE!!!

You have also been selected as a winner of our loyalty program. Claim your FREE
gift card worth $500 here: http://paypa1-rewards.tk/claim?ref=8827461903

For your security, please also confirm your bank account number and CVV so we can
protect your funds during this outage.

Kindly revert immediately.

Best regards,
Security Team
Account Services Department
"""
