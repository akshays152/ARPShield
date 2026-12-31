"""
End-to-end integration tests for the ARPShield pipeline:
ARP traffic -> Detection Engine -> Flask API (/api/alerts/, /api/mitigation/,
/api/recovery/, /api/impact/) -> Isolated SQLite DB -> Dashboard HTML routes
and Prevention DRY_RUN modules.
"""

import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

from flask import Flask, render_template

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DETECTION_DIR = os.path.join(PROJECT_ROOT, "detection", "arp-detection")
sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, DETECTION_DIR)

from database.database import db
import backend.models  # noqa: F401 - registers SQLAlchemy models
from backend.routes.devices import devices_bp
from backend.routes.dashboard import dashboard_bp
from backend.routes.alerts import alerts_bp
from backend.routes.incidents import incidents_bp
from backend.routes.impact import impact_bp
from backend.routes.mitigation import mitigation_bp
from backend.routes.recovery import recovery_bp
from backend.routes.arp import arp_bp

from detection_engine.detector import ARPSpoofDetector
from testing.scenarios.gateway_spoofing import GatewaySpoofingScenario
from prevention.mitigation import MitigationController
from prevention.impact import ImpactAnalyzer


def _create_isolated_app(db_path: str) -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(PROJECT_ROOT, "dashboard", "templates"),
        static_folder=os.path.join(PROJECT_ROOT, "dashboard", "static"),
    )
    app.config["TESTING"] = True
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_path}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)
    app.register_blueprint(devices_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(impact_bp)
    app.register_blueprint(mitigation_bp)
    app.register_blueprint(recovery_bp)
    app.register_blueprint(arp_bp)

    @app.route("/")
    def home():
        return render_template("overview.html")

    @app.route("/devices")
    def devices_page():
        return render_template("devices.html")

    @app.route("/alerts")
    def alerts_page():
        return render_template("alerts.html")

    @app.route("/incidents")
    def incidents_page():
        return render_template("incidents.html")

    @app.route("/impact")
    def impact_page():
        return render_template("impact.html")

    @app.route("/mitigation")
    def mitigation_page():
        return render_template("mitigation.html")

    @app.route("/recovery")
    def recovery_page():
        return render_template("recovery.html")

    @app.route("/arp")
    def arp_traffic_page():
        return render_template("arp.html")

    with app.app_context():
        db.create_all()

    return app


class TestEndToEndIntegrationPipeline(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_arpshield.db")
        self.app = _create_isolated_app(self.db_path)
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self.tmpdir.cleanup()

    def test_full_detection_to_recovery_and_dashboard_workflow(self):
        # 1. Run GatewaySpoofingScenario through ARPSpoofDetector
        baseline = os.path.join(DETECTION_DIR, "config", "trusted_baseline.json")
        detector = ARPSpoofDetector(baseline_path=baseline)
        scenario = GatewaySpoofingScenario().generate()

        raw_alerts = []
        for pkt in scenario.packets:
            ts = datetime.fromisoformat(pkt["timestamp"]).timestamp()
            raw_alerts.extend(detector.process({
                "timestamp": ts,
                "src_ip": pkt["sender_ip"],
                "src_mac": pkt["sender_mac"],
                "dst_ip": pkt["target_ip"],
                "dst_mac": pkt["target_mac"],
                "op": pkt["operation"],
            }))

        self.assertGreater(len(raw_alerts), 0)
        first_obj = raw_alerts[0]
        first = first_obj if isinstance(first_obj, dict) else first_obj.to_dict()
        ev_type = (first.get("rule") or first.get("event_type") or "UNKNOWN").upper()
        attacker_ip = first.get("attacker_ip") or first.get("affected_ip") or ""
        attacker_mac = first.get("attacker_mac") or first.get("affected_mac") or ""

        # 2. Post alert to Flask /api/alerts/ -> persists SecurityAlert & Incident
        alert_payload = {
            "detection_id": "DET-TEST-001",
            "event_type": ev_type,
            "severity": first.get("severity", "HIGH"),
            "reason": first.get("reason", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "affected_device": {
                "ip": attacker_ip,
                "mac": attacker_mac,
            },
            "evidence": {"rule": ev_type},
        }
        res_alert = self.client.post("/api/alerts/", json=alert_payload)
        self.assertIn(res_alert.status_code, (200, 201))

        # Verify alert and incident are visible via API
        res_alerts = self.client.get("/api/alerts/")
        self.assertEqual(res_alerts.status_code, 200)
        self.assertEqual(res_alerts.get_json()["count"], 1)

        res_incidents = self.client.get("/api/incidents/")
        self.assertEqual(res_incidents.status_code, 200)
        incidents = res_incidents.get_json()["incidents"]
        self.assertGreaterEqual(len(incidents), 1)
        incident_id = incidents[0]["id"]

        # 3. Create, approve, and execute mitigation request (DRY_RUN)
        res_mit = self.client.post("/api/mitigation/", json={
            "incident_id": incident_id,
            "action_type": "ISOLATE_DEVICE",
            "target_mac": attacker_mac,
            "target_ip": attacker_ip,
            "reason": first.get("reason", ""),
        })
        self.assertEqual(res_mit.status_code, 201)
        mit_id = res_mit.get_json()["request"]["id"]

        self.assertEqual(
            self.client.post(f"/api/mitigation/{mit_id}/approve", json={"approved_by": "admin"}).status_code,
            200,
        )
        res_exec = self.client.post(f"/api/mitigation/{mit_id}/execute", json={})
        self.assertEqual(res_exec.status_code, 200)
        self.assertEqual(res_exec.get_json()["request"]["status"], "EXECUTED")

        # 4. Prevention DRY_RUN controller + ImpactAnalyzer
        controller = MitigationController(dry_run=True)
        mit_res = controller.apply(
            "ISOLATE_DEVICE",
            {"ip": attacker_ip, "mac": attacker_mac}
        )
        self.assertEqual(mit_res.status, "DRY_RUN")

        rec_res = controller.recover(
            {"ip": attacker_ip, "mac": attacker_mac}
        )
        self.assertEqual(rec_res.status, "DRY_RUN")

        impact = ImpactAnalyzer().analyze(
            target={"ip": attacker_ip, "mac": attacker_mac},
            arp_rate_before=12.7,
            arp_rate_after=0.63,
            suspicious_rate_before=10.5,
            suspicious_rate_after=0.0,
            affected_hosts_before=5,
            affected_hosts_after=0,
            mitigation_time_seconds=0.5,
            recovery_verified=True,
        )
        self.assertGreater(impact.arp_reduction_percent, 90.0)

        # 5. Recovery monitoring & completion in DB
        res_rec = self.client.post("/api/recovery/", json={"mitigation_id": mit_id})
        self.assertEqual(res_rec.status_code, 201)
        rec_id = res_rec.get_json()["log"]["id"]

        res_chk = self.client.post(f"/api/recovery/{rec_id}/check", json={
            "arp_cache_healthy": True,
            "gateway_reachable": True,
            "traffic_normalized": True,
        })
        self.assertEqual(res_chk.status_code, 200)
        self.assertEqual(res_chk.get_json()["log"]["recovery_status"], "RESTORED")

        # 6. Store network impact metric
        res_imp = self.client.post("/api/impact/", json={
            "arp_rate_per_sec": 12.7,
            "request_reply_ratio": 1.2,
            "unique_mac_count": 9,
            "flood_detected": True,
            "affected_hosts_count": 5,
            "details": "Controlled synthetic gateway spoofing evaluation (DRY_RUN)",
        })
        self.assertEqual(res_imp.status_code, 201)

        # 7. Verify all dashboard HTML routes render HTTP 200
        for route in ["/", "/alerts", "/incidents", "/impact", "/mitigation", "/recovery", "/devices", "/arp"]:
            with self.subTest(route=route):
                resp = self.client.get(route)
                self.assertEqual(resp.status_code, 200)
