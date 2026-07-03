"""
report_generator.py
====================
Handles exporting analysis history/reports to CSV and PDF formats.

CSV export uses pandas for robust, spreadsheet-friendly output.
PDF export uses matplotlib's PdfPages backend to render a clean, single
-report summary page without requiring extra heavyweight PDF dependencies.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import matplotlib
matplotlib.use("Agg")  # headless rendering, required for server-side generation
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages


class ReportGenerator:
    """Generates downloadable CSV and PDF reports from analysis data."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    def export_history_csv(self, records: List[Dict[str, Any]], filename: str = "email_risk_history.csv") -> Path:
        """Export a list of analysis summary records to a CSV file."""
        df = pd.DataFrame(records)
        preferred_order = [
            "id", "timestamp", "subject", "sender", "score", "verdict",
            "confidence", "threat_count", "link_count", "word_count",
        ]
        existing_cols = [c for c in preferred_order if c in df.columns]
        remaining_cols = [c for c in df.columns if c not in existing_cols]
        df = df[existing_cols + remaining_cols]

        output_path = self.output_dir / filename
        df.to_csv(output_path, index=False)
        return output_path

    # ------------------------------------------------------------------ #
    def export_single_report_pdf(self, result: Dict[str, Any], filename: str | None = None) -> Path:
        """Render a single-page PDF summary of one analysis result."""
        filename = filename or f"{result.get('report_id', 'report')}.pdf"
        output_path = self.output_dir / filename

        verdict = result.get("verdict", "Unknown")
        score = result.get("score", 0)
        colors = {"Safe": "#16C784", "Suspicious": "#FFB020", "High Risk": "#FF3B5C"}
        color = colors.get(verdict, "#8B96AC")

        findings = result.get("findings", [])
        recommendations = result.get("recommendations", [])

        with PdfPages(output_path) as pdf:
            fig = plt.figure(figsize=(8.27, 11.69))  # A4
            fig.patch.set_facecolor("white")
            gs = fig.add_gridspec(6, 1, height_ratios=[1, 1, 2, 2, 2, 1])

            # Header
            ax_header = fig.add_subplot(gs[0])
            ax_header.axis("off")
            ax_header.text(0.02, 0.7, "Email Risk Analyzer", fontsize=20, fontweight="bold")
            ax_header.text(0.02, 0.35, "Security Analysis Report", fontsize=12, color="#555555")
            ax_header.text(0.98, 0.55, f"Report ID: {result.get('report_id', 'N/A')}",
                            fontsize=9, ha="right", color="#777777")

            # Score summary
            ax_score = fig.add_subplot(gs[1])
            ax_score.axis("off")
            ax_score.add_patch(plt.Rectangle((0.02, 0.1), 0.3, 0.75, color=color, alpha=0.15,
                                              transform=ax_score.transAxes))
            ax_score.text(0.17, 0.6, f"{score}/100", fontsize=22, fontweight="bold",
                          ha="center", color=color, transform=ax_score.transAxes)
            ax_score.text(0.17, 0.25, verdict.upper(), fontsize=11, fontweight="bold",
                          ha="center", color=color, transform=ax_score.transAxes)
            ax_score.text(0.40, 0.7, f"Subject: {result.get('subject', 'N/A')}", fontsize=10,
                          transform=ax_score.transAxes)
            ax_score.text(0.40, 0.5, f"Sender: {result.get('sender', 'N/A')}", fontsize=10,
                          transform=ax_score.transAxes)
            ax_score.text(0.40, 0.3, f"Confidence: {result.get('confidence', 0)}%", fontsize=10,
                          transform=ax_score.transAxes)
            ax_score.text(0.40, 0.1, f"Threats Detected: {result.get('threat_count', 0)}", fontsize=10,
                          transform=ax_score.transAxes)

            # Findings table
            ax_findings = fig.add_subplot(gs[2:4])
            ax_findings.axis("off")
            ax_findings.text(0, 1.0, "Detected Threats", fontsize=13, fontweight="bold",
                             transform=ax_findings.transAxes)
            y = 0.92
            if findings:
                for f in findings[:8]:
                    line = f"• [{f['severity'].upper()}] {f['category']} (+{f['points']} pts)"
                    ax_findings.text(0, y, line, fontsize=9, fontweight="bold",
                                     transform=ax_findings.transAxes)
                    y -= 0.05
                    desc = f['description']
                    ax_findings.text(0.02, y, self._wrap(desc, 100), fontsize=8, color="#444444",
                                     transform=ax_findings.transAxes)
                    y -= 0.10
            else:
                ax_findings.text(0, y, "No threat indicators detected.", fontsize=9,
                                 transform=ax_findings.transAxes)

            # Recommendations
            ax_rec = fig.add_subplot(gs[4])
            ax_rec.axis("off")
            ax_rec.text(0, 1.0, "Recommendations", fontsize=13, fontweight="bold",
                       transform=ax_rec.transAxes)
            y = 0.8
            for rec in recommendations[:5]:
                ax_rec.text(0, y, f"- {self._wrap(rec, 100)}", fontsize=8.5,
                          transform=ax_rec.transAxes)
                y -= 0.18

            # Footer
            ax_footer = fig.add_subplot(gs[5])
            ax_footer.axis("off")
            ax_footer.text(0.5, 0.5, "Generated by Email Risk Analyzer — for educational / security-awareness purposes only.",
                          fontsize=7.5, ha="center", color="#999999", transform=ax_footer.transAxes)

            pdf.savefig(fig, bbox_inches="tight")
            plt.close(fig)

        return output_path

    @staticmethod
    def _wrap(text: str, width: int) -> str:
        import textwrap
        return "\n".join(textwrap.wrap(text, width=width)) if len(text) > width else text
