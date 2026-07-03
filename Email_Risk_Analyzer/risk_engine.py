"""
risk_engine.py
==============
The core rule-based detection engine for the Email Risk Analyzer.

This module defines every phishing / social-engineering heuristic used to
score an email between 0 (safe) and 100 (high risk). Each detector returns
a `ThreatFinding` describing what was found, how many points it contributes,
and a human-readable explanation so the UI can tell the user *why* the
email was flagged.

The engine is intentionally rule-based (rather than ML-based) so that its
behaviour is fully transparent, testable, and explainable -- an important
property for a security-education tool.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import List

from config import Config


@dataclass
class ThreatFinding:
    """A single detected threat indicator."""

    category: str          # e.g. "Urgency Language"
    description: str       # human-readable explanation
    severity: str          # "low" | "medium" | "high"
    points: int            # contribution to the overall risk score
    evidence: List[str] = field(default_factory=list)  # matched snippets


# --------------------------------------------------------------------------- #
# Keyword / pattern dictionaries
# --------------------------------------------------------------------------- #

URGENCY_PHRASES = [
    "urgent", "immediately", "immediate action", "act now", "act immediately",
    "right away", "as soon as possible", "asap", "time sensitive",
    "limited time", "expires today", "expires soon", "final notice",
    "last chance", "within 24 hours", "within 48 hours", "respond immediately",
]

ACCOUNT_THREAT_PHRASES = [
    "verify your account", "account suspended", "account will be closed",
    "account has been locked", "confirm your identity", "unusual activity",
    "suspicious login", "your account is at risk", "reactivate your account",
    "update your account", "account deactivation", "security alert",
]

PRIZE_SCAM_PHRASES = [
    "you have won", "you've won", "lottery", "prize", "gift card",
    "claim your reward", "congratulations you", "free gift", "cash prize",
    "sweepstakes", "you are a winner", "selected as a winner",
]

CREDENTIAL_THEFT_PHRASES = [
    "enter your password", "confirm your password", "verify your password",
    "your login credentials", "one time password", "otp code", "enter otp",
    "social security number", "ssn", "date of birth and password",
    "click here to login", "login to verify",
]

FINANCIAL_REQUEST_PHRASES = [
    "bank account number", "credit card number", "cvv", "routing number",
    "wire transfer", "bitcoin", "cryptocurrency payment", "western union",
    "send payment", "gift card codes", "payment overdue", "invoice attached",
    "outstanding invoice", "update billing information", "tax refund",
]

CEO_FRAUD_PHRASES = [
    "are you available", "urgent request from ceo", "confidential task",
    "keep this between us", "don't tell anyone", "wire the funds",
    "i need you to purchase", "handle this discreetly", "trusted with a task",
    "i'm in a meeting", "can't talk right now", "need this done quietly",
]

ATTACHMENT_WARNING_PHRASES = [
    "open the attachment", "download the attachment", "see attached invoice",
    "enable macros", "enable content", "attached document requires",
    "open attachment to view",
]

GRAMMAR_RED_FLAGS = [
    "kindly revert", "do the needful", "dear valued customer",
    "dear customer", "dear account holder", "valued member",
]

# Common URL shorteners often abused to disguise malicious destinations
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "shorte.st", "rebrand.ly", "tiny.cc", "rb.gy",
}

# Domains frequently impersonated by typosquatters
COMMONLY_SPOOFED_BRANDS = [
    "paypal", "microsoft", "apple", "amazon", "google", "netflix", "bankofamerica",
    "wellsfargo", "chase", "facebook", "instagram", "linkedin", "dhl", "fedex",
    "irs", "ups",
]

URL_PATTERN = re.compile(
    r"(https?://[^\s<>\")']+|www\.[^\s<>\")']+)", re.IGNORECASE
)

EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


class RiskEngine:
    """Rule-based phishing / risk scoring engine."""

    def __init__(self) -> None:
        self.max_score = 100

    # ------------------------------------------------------------------ #
    # Individual detectors
    # ------------------------------------------------------------------ #

    @staticmethod
    def _find_phrases(text_lower: str, phrases: List[str]) -> List[str]:
        return [p for p in phrases if p in text_lower]

    def _check_urgency(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, URGENCY_PHRASES)
        if not hits:
            return None
        points = min(15, 5 + 2 * len(hits))
        return ThreatFinding(
            category="Urgency & Pressure Tactics",
            description="The email uses urgent or high-pressure language designed to rush the "
                         "reader into acting without careful thought — a hallmark social "
                         "engineering technique.",
            severity="medium",
            points=points,
            evidence=hits[:6],
        )

    def _check_account_threats(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, ACCOUNT_THREAT_PHRASES)
        if not hits:
            return None
        points = min(18, 6 + 3 * len(hits))
        return ThreatFinding(
            category="Account Suspension / Verification Threats",
            description="Claims that your account is suspended, locked, or requires urgent "
                         "verification — a classic phishing pretext used to drive victims to "
                         "fake login pages.",
            severity="high",
            points=points,
            evidence=hits[:6],
        )

    def _check_prize_scam(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, PRIZE_SCAM_PHRASES)
        if not hits:
            return None
        points = min(20, 8 + 3 * len(hits))
        return ThreatFinding(
            category="Lottery / Prize / Gift Card Scam",
            description="Unsolicited claims that you have won a prize, lottery, or gift card. "
                         "Legitimate organizations never ask you to pay or provide personal "
                         "data to 'claim' winnings.",
            severity="high",
            points=points,
            evidence=hits[:6],
        )

    def _check_credential_theft(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, CREDENTIAL_THEFT_PHRASES)
        if not hits:
            return None
        points = min(25, 10 + 3 * len(hits))
        return ThreatFinding(
            category="Credential / OTP Theft Attempt",
            description="The email directly requests passwords, login credentials, or one-time "
                         "passcodes. No legitimate service will ever ask for these over email.",
            severity="high",
            points=points,
            evidence=hits[:6],
        )

    def _check_financial_requests(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, FINANCIAL_REQUEST_PHRASES)
        if not hits:
            return None
        points = min(22, 8 + 3 * len(hits))
        return ThreatFinding(
            category="Financial / Payment Scam",
            description="Requests financial details or payment via high-risk, hard-to-trace "
                         "channels (wire transfer, cryptocurrency, gift cards) or references "
                         "unexpected invoices/billing issues.",
            severity="high",
            points=points,
            evidence=hits[:6],
        )

    def _check_ceo_fraud(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, CEO_FRAUD_PHRASES)
        if not hits:
            return None
        points = min(20, 10 + 2 * len(hits))
        return ThreatFinding(
            category="CEO Fraud / Business Email Compromise (BEC)",
            description="Language patterns consistent with executive impersonation scams — "
                         "urgent, secretive requests supposedly from a boss or executive, "
                         "often asking for wire transfers or gift card purchases.",
            severity="high",
            points=points,
            evidence=hits[:6],
        )

    def _check_attachment_warning(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, ATTACHMENT_WARNING_PHRASES)
        if not hits:
            return None
        return ThreatFinding(
            category="Suspicious Attachment Prompt",
            description="Encourages opening an attachment or enabling macros/content — a "
                         "common malware delivery mechanism.",
            severity="high",
            points=14,
            evidence=hits[:6],
        )

    def _check_grammar_red_flags(self, text_lower: str) -> ThreatFinding | None:
        hits = self._find_phrases(text_lower, GRAMMAR_RED_FLAGS)
        if not hits:
            return None
        return ThreatFinding(
            category="Generic Greeting / Poor Grammar Indicators",
            description="Uses generic greetings ('Dear Customer') and phrasing commonly seen "
                         "in mass-produced phishing templates rather than personalized, "
                         "legitimate correspondence.",
            severity="low",
            points=6,
            evidence=hits[:6],
        )

    def _check_caps_and_punctuation(self, original_text: str) -> List[ThreatFinding]:
        findings: List[ThreatFinding] = []

        words = re.findall(r"[A-Za-z]+", original_text)
        if words:
            caps_words = [w for w in words if len(w) > 2 and w.isupper()]
            ratio = len(caps_words) / len(words)
            if ratio > 0.15 and len(caps_words) >= 3:
                findings.append(
                    ThreatFinding(
                        category="Excessive Capitalization",
                        description="An unusually high proportion of ALL-CAPS words is used, "
                                     "often intended to create alarm or a false sense of urgency.",
                        severity="low",
                        points=8,
                        evidence=caps_words[:6],
                    )
                )

        exclamations = original_text.count("!")
        if exclamations >= 3:
            findings.append(
                ThreatFinding(
                    category="Excessive Punctuation",
                    description="Multiple exclamation marks are used to manufacture urgency or "
                                 "excitement, a common trait of scam emails.",
                    severity="low",
                    points=min(8, exclamations),
                    evidence=[f"{exclamations} exclamation marks found"],
                )
            )

        return findings

    def _check_random_numbers(self, original_text: str) -> ThreatFinding | None:
        # Long digit sequences unrelated to phone numbers/dates (e.g. fake tracking / ref codes)
        matches = re.findall(r"\b\d{6,}\b", original_text)
        if not matches:
            return None
        return ThreatFinding(
            category="Suspicious Reference / Tracking Numbers",
            description="Contains long, random-looking numeric strings often used as fake "
                         "reference, tracking, or case numbers to appear official.",
            severity="low",
            points=5,
            evidence=matches[:5],
        )

    def _check_links(self, original_text: str) -> List[ThreatFinding]:
        findings: List[ThreatFinding] = []
        urls = URL_PATTERN.findall(original_text)

        if not urls:
            return findings

        if len(urls) >= 4:
            findings.append(
                ThreatFinding(
                    category="Multiple Links",
                    description="The email contains an unusually high number of links, which "
                                 "can be used to overwhelm the reader or bury a malicious link "
                                 "among legitimate-looking ones.",
                    severity="medium",
                    points=10,
                    evidence=[f"{len(urls)} links detected"],
                )
            )

        shortened = []
        typosquat_hits = []
        for url in urls:
            domain = self._extract_domain(url)
            if not domain:
                continue
            if any(shortener in domain for shortener in URL_SHORTENERS):
                shortened.append(url)

            normalized_domain = self._normalize_leetspeak(domain)
            for brand in COMMONLY_SPOOFED_BRANDS:
                brand_hit = brand in domain or brand in normalized_domain
                if brand_hit and not domain.endswith(f"{brand}.com"):
                    typosquat_hits.append(f"{url} (mimics '{brand}')")

        if shortened:
            findings.append(
                ThreatFinding(
                    category="Shortened / Obfuscated URLs",
                    description="Uses URL-shortening services that hide the true destination "
                                 "of the link, a common phishing evasion technique.",
                    severity="high",
                    points=min(18, 6 + 4 * len(shortened)),
                    evidence=shortened[:5],
                )
            )

        if typosquat_hits:
            findings.append(
                ThreatFinding(
                    category="Possible Brand Impersonation / Typosquatting",
                    description="Contains links whose domain names closely resemble well-known "
                                 "brands but do not match their official domains — a strong "
                                 "indicator of a phishing/impersonation attempt.",
                    severity="high",
                    points=min(25, 12 * len(typosquat_hits)),
                    evidence=typosquat_hits[:5],
                )
            )

        return findings

    @staticmethod
    def _normalize_leetspeak(domain: str) -> str:
        """
        Normalize common character-substitution tricks used in typosquatted
        domains (e.g. 'paypa1' -> 'paypal', 'micr0soft' -> 'microsoft') so
        brand-impersonation checks can catch them alongside plain substring
        matches.
        """
        translation = str.maketrans({
            "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a",
        })
        return domain.translate(translation)

    @staticmethod
    def _extract_domain(url: str) -> str:
        try:
            import tldextract
            extracted = tldextract.extract(url)
            return ".".join(part for part in [extracted.domain, extracted.suffix] if part).lower()
        except Exception:
            cleaned = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
            cleaned = re.sub(r"^www\.", "", cleaned, flags=re.IGNORECASE)
            return cleaned.split("/")[0].lower()

    def _check_sender_mismatch(self, sender: str, text: str) -> ThreatFinding | None:
        if not sender:
            return None
        sender_lower = sender.lower()
        domain_match = re.search(r"@([\w.-]+)", sender_lower)
        if not domain_match:
            return None
        domain = domain_match.group(1)

        free_providers = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com"}
        claims_corporate = any(
            word in text.lower() for word in ["official", "corporate", "our company", "hr department", "it department"]
        )
        if domain in free_providers and claims_corporate:
            return ThreatFinding(
                category="Sender Domain Mismatch",
                description="The sender uses a free/personal email provider while claiming to "
                             "represent an official company or department — a common "
                             "impersonation red flag.",
                severity="medium",
                points=12,
                evidence=[sender],
            )
        return None

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def analyze(self, email_text: str, sender: str = "") -> dict:
        """
        Run all detectors against the given email text and compute an
        aggregate risk score.

        Args:
            email_text: Raw email body (plain text or HTML).
            sender: Optional sender address for sender-mismatch checks.

        Returns:
            A dictionary containing the score, verdict, and all findings.
        """
        text_lower = email_text.lower()
        findings: List[ThreatFinding] = []

        single_checks = [
            self._check_urgency(text_lower),
            self._check_account_threats(text_lower),
            self._check_prize_scam(text_lower),
            self._check_credential_theft(text_lower),
            self._check_financial_requests(text_lower),
            self._check_ceo_fraud(text_lower),
            self._check_attachment_warning(text_lower),
            self._check_grammar_red_flags(text_lower),
            self._check_random_numbers(email_text),
            self._check_sender_mismatch(sender, email_text),
        ]
        findings.extend([f for f in single_checks if f is not None])
        findings.extend(self._check_caps_and_punctuation(email_text))
        findings.extend(self._check_links(email_text))

        raw_score = sum(f.points for f in findings)
        score = min(self.max_score, raw_score)

        verdict = self._score_to_verdict(score)

        return {
            "score": score,
            "verdict": verdict,
            "findings": [
                {
                    "category": f.category,
                    "description": f.description,
                    "severity": f.severity,
                    "points": f.points,
                    "evidence": f.evidence,
                }
                for f in sorted(findings, key=lambda f: f.points, reverse=True)
            ],
            "links": URL_PATTERN.findall(email_text),
            "confidence": self._compute_confidence(findings, score),
        }

    @staticmethod
    def _score_to_verdict(score: int) -> str:
        if score <= Config.SAFE_MAX_SCORE:
            return "Safe"
        if score <= Config.SUSPICIOUS_MAX_SCORE:
            return "Suspicious"
        return "High Risk"

    @staticmethod
    def _compute_confidence(findings: List[ThreatFinding], score: int) -> int:
        """
        Estimate a confidence percentage based on the number and severity
        of corroborating signals. More independent signals -> higher
        confidence in the verdict.
        """
        if not findings:
            return 96  # confidently safe when nothing was detected
        signal_strength = sum(2 if f.severity == "high" else 1 for f in findings)
        confidence = 55 + min(40, signal_strength * 4)
        return min(99, confidence)


def get_recommendations(verdict: str, findings: List[dict]) -> List[str]:
    """Generate actionable recommendations based on the verdict and findings."""
    recs: List[str] = []
    categories = {f["category"] for f in findings}

    if verdict == "Safe":
        recs.append("No major threat indicators were detected, but always stay cautious with unexpected emails.")
        recs.append("Verify the sender's address matches the organization's official domain before acting.")
        return recs

    recs.append("Do not click any links or download attachments until you verify the sender independently.")

    if "Credential / OTP Theft Attempt" in categories:
        recs.append("Never enter your password or OTP through a link in an email. Navigate to the official site directly.")
    if "Financial / Payment Scam" in categories:
        recs.append("Do not send money, gift cards, or wire transfers based on this email. Confirm requests by phone.")
    if "Possible Brand Impersonation / Typosquatting" in categories:
        recs.append("Inspect the sender's domain carefully — it may closely mimic a trusted brand.")
    if "Shortened / Obfuscated URLs" in categories:
        recs.append("Avoid clicking shortened links. Hover to preview or expand them before visiting.")
    if "CEO Fraud / Business Email Compromise (BEC)" in categories:
        recs.append("Verify any unusual request from an executive through a separate, trusted communication channel.")
    if "Suspicious Attachment Prompt" in categories:
        recs.append("Do not enable macros or open unexpected attachments. Scan them with antivirus software first.")

    recs.append("Report this email to your IT/security team using the 'Report Phishing' feature if available.")

    if verdict == "High Risk":
        recs.append("Delete this email after reporting it. Do not reply or forward it to others.")

    # Deduplicate while preserving order
    seen = set()
    unique_recs = []
    for r in recs:
        if r not in seen:
            unique_recs.append(r)
            seen.add(r)
    return unique_recs
