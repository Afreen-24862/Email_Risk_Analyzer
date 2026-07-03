"""
app.py
======
Main Flask application entry point for the Email Risk Analyzer.

Run with:
    python app.py

The app automatically opens http://127.0.0.1:5000 in the default browser.
"""

from __future__ import annotations

import json
import threading
import webbrowser
from datetime import datetime

from flask import (
    Flask, render_template, request, jsonify, send_file, flash, redirect, url_for
)

import plotly.graph_objects as go
import plotly.utils

from analysis import EmailAnalyzer, SAMPLE_PHISHING_EMAIL
from config import Config
from database import Database
from report_generator import ReportGenerator
from utils import setup_logger, format_timestamp

# --------------------------------------------------------------------------- #
# App / service initialization
# --------------------------------------------------------------------------- #

Config.ensure_directories()

app = Flask(__name__)
app.config.from_object(Config)

logger = setup_logger(__name__, Config.LOGS_DIR)
db = Database(Config.DATABASE_PATH)
analyzer = EmailAnalyzer()
report_generator = ReportGenerator(Config.REPORTS_DIR)

# Make format_timestamp available as a Jinja filter/global in every template.
app.jinja_env.filters["fmt_ts"] = format_timestamp
app.jinja_env.globals["app_name"] = Config.APP_NAME
app.jinja_env.globals["app_version"] = Config.APP_VERSION


# --------------------------------------------------------------------------- #
# Chart builders (Plotly -> JSON for client-side rendering)
# --------------------------------------------------------------------------- #

def build_gauge_chart(score: int, verdict: str) -> str:
    color_map = {"Safe": "#16C784", "Suspicious": "#FFB020", "High Risk": "#FF3B5C"}
    color = color_map.get(verdict, "#00D9C0")

    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={"suffix": " / 100", "font": {"size": 36, "color": color, "family": "JetBrains Mono"}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#8B96AC", "tickfont": {"color": "#8B96AC"}},
            "bar": {"color": color, "thickness": 0.3},
            "bgcolor": "rgba(0,0,0,0)",
            "borderwidth": 0,
            "steps": [
                {"range": [0, 30], "color": "rgba(22,199,132,0.18)"},
                {"range": [30, 60], "color": "rgba(255,176,32,0.18)"},
                {"range": [60, 100], "color": "rgba(255,59,92,0.18)"},
            ],
            "threshold": {
                "line": {"color": color, "width": 4},
                "thickness": 0.85,
                "value": score,
            },
        },
    ))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": "#E8ECF4", "family": "Inter"},
        margin=dict(l=20, r=20, t=30, b=10),
        height=280,
    )
    return json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)


def build_severity_pie(severity_breakdown: dict) -> str:
    labels = list(severity_breakdown.keys()) or ["none"]
    values = list(severity_breakdown.values()) or [1]
    color_map = {"high": "#FF3B5C", "medium": "#FFB020", "low": "#00D9C0", "none": "#253352"}
    colors = [color_map.get(l, "#8B96AC") for l in labels]

    fig = go.Figure(data=[go.Pie(
        labels=[l.capitalize() for l in labels],
        values=values,
        hole=0.55,
        marker=dict(colors=colors, line=dict(color="#0B1220", width=2)),
        textfont=dict(color="#E8ECF4", family="Inter"),
    )])
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#E8ECF4", "family": "Inter"},
        margin=dict(l=10, r=10, t=30, b=10),
        height=300,
        showlegend=True,
        legend=dict(orientation="h", y=-0.1),
    )
    return json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)


def build_category_bar(findings: list) -> str:
    categories = [f["category"] for f in findings]
    points = [f["points"] for f in findings]
    severities = [f["severity"] for f in findings]
    color_map = {"high": "#FF3B5C", "medium": "#FFB020", "low": "#00D9C0"}
    colors = [color_map.get(s, "#8B96AC") for s in severities]

    fig = go.Figure(data=[go.Bar(
        x=points,
        y=categories,
        orientation="h",
        marker=dict(color=colors, line=dict(color="#0B1220", width=1)),
        text=[f"+{p}" for p in points],
        textposition="outside",
        textfont=dict(color="#E8ECF4"),
    )])
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#E8ECF4", "family": "Inter"},
        margin=dict(l=10, r=40, t=20, b=20),
        height=max(220, 45 * max(1, len(categories))),
        xaxis=dict(title="Risk Points", gridcolor="#253352", zeroline=False),
        yaxis=dict(autorange="reversed"),
    )
    return json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)


def build_history_timeline(records: list) -> str:
    records_sorted = sorted(records, key=lambda r: r["timestamp"])
    timestamps = [r["timestamp"] for r in records_sorted]
    scores = [r["score"] for r in records_sorted]
    color_map = {"Safe": "#16C784", "Suspicious": "#FFB020", "High Risk": "#FF3B5C"}
    colors = [color_map.get(r["verdict"], "#00D9C0") for r in records_sorted]

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=timestamps, y=scores, mode="lines+markers",
        line=dict(color="#00D9C0", width=2),
        marker=dict(color=colors, size=9, line=dict(color="#0B1220", width=1)),
        fill="tozeroy", fillcolor="rgba(0,217,192,0.08)",
    ))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#E8ECF4", "family": "Inter"},
        margin=dict(l=10, r=10, t=20, b=10),
        height=280,
        xaxis=dict(gridcolor="#253352", title="Analysis Time"),
        yaxis=dict(gridcolor="#253352", title="Risk Score", range=[0, 100]),
    )
    return json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)


# --------------------------------------------------------------------------- #
# Routes: pages
# --------------------------------------------------------------------------- #

@app.route("/")
def home():
    stats = db.get_statistics()
    recent = db.get_all(limit=5)
    return render_template("index.html", stats=stats, recent=recent, app_name=Config.APP_NAME)


@app.route("/analyzer")
def analyzer_page():
    return render_template("analyzer.html", sample_email=SAMPLE_PHISHING_EMAIL)


@app.route("/results/<report_id>")
def results_page(report_id):
    result = db.get_by_id(report_id)
    if not result:
        flash("Report not found.", "error")
        return redirect(url_for("reports_page"))

    gauge_json = build_gauge_chart(result["score"], result["verdict"])
    pie_json = build_severity_pie(result.get("severity_breakdown", {}))
    bar_json = build_category_bar(result.get("findings", []))

    return render_template(
        "results.html",
        result=result,
        gauge_json=gauge_json,
        pie_json=pie_json,
        bar_json=bar_json,
        format_timestamp=format_timestamp,
    )


@app.route("/reports")
def reports_page():
    records = db.get_all()
    stats = db.get_statistics()
    timeline_json = build_history_timeline(records) if records else None
    return render_template("reports.html", records=records, stats=stats, timeline_json=timeline_json)


@app.route("/about")
def about_page():
    return render_template("about.html")


# --------------------------------------------------------------------------- #
# Routes: API / actions
# --------------------------------------------------------------------------- #

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze pasted email content and persist the result."""
    data = request.get_json(silent=True) or {}
    email_text = (data.get("email_text") or "").strip()

    if not email_text:
        return jsonify({"success": False, "error": "Please paste email content to analyze."}), 400

    if len(email_text) > Config.MAX_EMAIL_LENGTH:
        return jsonify({"success": False, "error": f"Email content exceeds {Config.MAX_EMAIL_LENGTH} characters."}), 400

    try:
        result = analyzer.analyze_email(email_text)
        db.save_analysis(result)
        logger.info(f"Analyzed email '{result['report_id']}' -> {result['verdict']} ({result['score']})")
        return jsonify({"success": True, "report_id": result["report_id"], "redirect": url_for("results_page", report_id=result["report_id"])})
    except Exception as exc:  # noqa: BLE001
        logger.exception("Error during email analysis")
        return jsonify({"success": False, "error": "An internal error occurred while analyzing the email."}), 500


@app.route("/api/reports/search")
def api_search_reports():
    query = request.args.get("q", "")
    verdict = request.args.get("verdict", "all")
    records = db.search(query=query, verdict_filter=verdict)
    return jsonify({"success": True, "records": records})


@app.route("/api/reports/<report_id>", methods=["DELETE"])
def api_delete_report(report_id):
    deleted = db.delete_by_id(report_id)
    if deleted:
        logger.info(f"Deleted report {report_id}")
        return jsonify({"success": True})
    return jsonify({"success": False, "error": "Report not found."}), 404


@app.route("/api/reports/clear", methods=["DELETE"])
def api_clear_reports():
    count = db.delete_all()
    logger.info(f"Cleared {count} reports")
    return jsonify({"success": True, "deleted": count})


@app.route("/export/csv")
def export_csv():
    records = db.get_all()
    if not records:
        flash("No reports available to export.", "error")
        return redirect(url_for("reports_page"))
    path = report_generator.export_history_csv(records)
    return send_file(path, as_attachment=True, download_name="email_risk_history.csv")


@app.route("/wordcloud/<report_id>.png")
def wordcloud_image(report_id):
    """Generate a word-cloud PNG image highlighting frequent/suspicious terms in the email."""
    import io
    from wordcloud import WordCloud, STOPWORDS

    result = db.get_by_id(report_id)
    if not result:
        return "", 404

    text = (result.get("raw_text") or result.get("raw_text_preview") or "").strip()
    if not text:
        text = "no content available"

    stopwords = set(STOPWORDS)
    wc = WordCloud(
        width=900,
        height=420,
        background_color=None,
        mode="RGBA",
        colormap="cool",
        stopwords=stopwords,
        collocations=False,
        max_words=80,
    ).generate(text)

    buf = io.BytesIO()
    wc.to_image().save(buf, format="PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png")


@app.route("/export/pdf/<report_id>")
def export_pdf(report_id):
    result = db.get_by_id(report_id)
    if not result:
        flash("Report not found.", "error")
        return redirect(url_for("reports_page"))
    path = report_generator.export_single_report_pdf(result)
    return send_file(path, as_attachment=True, download_name=f"{report_id}.pdf")


@app.route("/api/stats")
def api_stats():
    return jsonify({"success": True, "stats": db.get_statistics()})


# --------------------------------------------------------------------------- #
# Error handlers
# --------------------------------------------------------------------------- #

@app.errorhandler(404)
def not_found(_error):
    return render_template("layout.html", content_404=True), 404


@app.errorhandler(500)
def server_error(_error):
    logger.error("Internal server error", exc_info=True)
    return jsonify({"success": False, "error": "Internal server error."}), 500


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def _open_browser() -> None:
    webbrowser.open(f"http://{Config.HOST}:{Config.PORT}/")


if __name__ == "__main__":
    if Config.OPEN_BROWSER:
        threading.Timer(1.25, _open_browser).start()

    logger.info(f"Starting {Config.APP_NAME} v{Config.APP_VERSION} on http://{Config.HOST}:{Config.PORT}")
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG, use_reloader=False)
