"""
test_routes.py
===============
Integration tests for the Flask application routes using Flask's test client.
"""

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest  # noqa: E402

from app import app as flask_app  # noqa: E402


@pytest.fixture
def client():
    flask_app.config.update(TESTING=True)
    with flask_app.test_client() as test_client:
        yield test_client


class TestPageRoutes:
    def test_home_page_loads(self, client):
        response = client.get("/")
        assert response.status_code == 200
        assert b"Email" in response.data

    def test_analyzer_page_loads(self, client):
        response = client.get("/analyzer")
        assert response.status_code == 200
        assert b"Analyze" in response.data

    def test_reports_page_loads(self, client):
        response = client.get("/reports")
        assert response.status_code == 200

    def test_about_page_loads(self, client):
        response = client.get("/about")
        assert response.status_code == 200

    def test_unknown_route_returns_404(self, client):
        response = client.get("/this-route-does-not-exist")
        assert response.status_code == 404


class TestAnalyzeApi:
    def test_analyze_requires_email_text(self, client):
        response = client.post(
            "/api/analyze",
            data=json.dumps({}),
            content_type="application/json",
        )
        assert response.status_code == 400
        data = response.get_json()
        assert data["success"] is False

    def test_analyze_valid_email_returns_report(self, client):
        response = client.post(
            "/api/analyze",
            data=json.dumps({"email_text": "URGENT: verify your password immediately!"}),
            content_type="application/json",
        )
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert "report_id" in data
        assert "redirect" in data

    def test_results_page_loads_after_analysis(self, client):
        post_resp = client.post(
            "/api/analyze",
            data=json.dumps({"email_text": "Just a normal friendly email, see you soon."}),
            content_type="application/json",
        )
        report_id = post_resp.get_json()["report_id"]
        get_resp = client.get(f"/results/{report_id}")
        assert get_resp.status_code == 200

    def test_results_page_missing_report_redirects(self, client):
        response = client.get("/results/NON-EXISTENT-ID", follow_redirects=True)
        assert response.status_code == 200  # redirected to reports page


class TestReportsApi:
    def test_stats_endpoint(self, client):
        response = client.get("/api/stats")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert "total" in data["stats"]

    def test_search_endpoint(self, client):
        response = client.get("/api/reports/search?q=&verdict=all")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert isinstance(data["records"], list)

    def test_delete_nonexistent_report(self, client):
        response = client.delete("/api/reports/NON-EXISTENT-ID")
        assert response.status_code == 404

    def test_delete_existing_report(self, client):
        post_resp = client.post(
            "/api/analyze",
            data=json.dumps({"email_text": "Temporary email for delete test."}),
            content_type="application/json",
        )
        report_id = post_resp.get_json()["report_id"]
        del_resp = client.delete(f"/api/reports/{report_id}")
        assert del_resp.status_code == 200
        assert del_resp.get_json()["success"] is True
