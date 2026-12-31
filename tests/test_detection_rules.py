"""
Comprehensive unit and boundary tests for all seven detection rules in
Person 2's ARPSpoofDetector, plus metrics/FPR edge cases.
"""

import os
import sys
import time
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DETECTION_DIR = os.path.join(PROJECT_ROOT, "detection", "arp-detection")

sys.path.insert(0, PROJECT_ROOT)
sys.path.insert(0, DETECTION_DIR)

from detection_engine.detector import ARPSpoofDetector
from testing.evaluation.detection_metrics import compute_detection_metrics


def _make_detector() -> ARPSpoofDetector:
    baseline = os.path.join(DETECTION_DIR, "config", "trusted_baseline.json")
    return ARPSpoofDetector(baseline_path=baseline)


def _pkt(
    src_ip="192.168.1.10",
    src_mac="11:22:33:44:55:66",
    dst_ip="192.168.1.1",
    dst_mac="aa:bb:cc:dd:ee:01",
    op="request",
    ts=None,
):
    return {
        "timestamp": ts if ts is not None else time.time(),
        "src_ip": src_ip,
        "src_mac": src_mac,
        "dst_ip": dst_ip,
        "dst_mac": dst_mac,
        "op": op,
    }


def _rules(alerts):
    """Extract rule/event_type names from either dict or DetectionEvent."""
    out = set()
    for a in alerts:
        if isinstance(a, dict):
            out.add(a.get("rule") or a.get("event_type"))
        else:
            out.add(getattr(a, "event_type", None) or getattr(a, "rule", None))
    return out


def _field(alert, key, default=None):
    if isinstance(alert, dict):
        return alert.get(key, default)
    return getattr(alert, key, default)


class TestSevenDetectionRules(unittest.TestCase):
    """Direct positive, negative, and boundary tests for all 7 rules."""

    def test_rule1_baseline_violation_positive_and_negative(self):
        det = _make_detector()
        # Trusted IP + trusted MAC (case-insensitive) -> 0 alerts
        alerts = det.process(_pkt(
            src_ip="192.168.1.10",
            src_mac="11:22:33:44:55:66".upper(),
            op="request",
        ))
        self.assertEqual(alerts, [])

        # Trusted IP + wrong MAC -> baseline_violation
        alerts = det.process(_pkt(
            src_ip="192.168.1.10",
            src_mac="de:ad:be:ef:00:01",
            op="request",
        ))
        rules = _rules(alerts)
        self.assertIn("baseline_violation", rules)

    def test_rule2_gateway_impersonation(self):
        det = _make_detector()
        # Legitimate gateway reply -> 0 alerts
        alerts = det.process(_pkt(
            src_ip="192.168.1.1",
            src_mac="aa:bb:cc:dd:ee:01",
            dst_ip="192.168.1.10",
            dst_mac="11:22:33:44:55:66",
            op="reply",
        ))
        self.assertEqual(alerts, [])

        # Spoofed gateway reply -> gateway_impersonation (CRITICAL)
        alerts = det.process(_pkt(
            src_ip="192.168.1.1",
            src_mac="aa:bb:cc:dd:ee:99",
            dst_ip="192.168.1.10",
            dst_mac="11:22:33:44:55:66",
            op="reply",
        ))
        gw_alerts = [a for a in alerts if _field(a, "event_type") == "gateway_impersonation" or _field(a, "rule") == "gateway_impersonation"]
        self.assertEqual(len(gw_alerts), 1)
        self.assertEqual(str(_field(gw_alerts[0], "severity", "")).upper(), "CRITICAL")

    def test_rule3_ip_mac_conflict(self):
        det = _make_detector()
        # Non-baseline IP first seen with MAC A -> 0 alerts
        self.assertEqual(det.process(_pkt(
            src_ip="192.168.1.50",
            src_mac="00:11:22:33:44:50",
            op="request",
        )), [])

        # Same IP claimed by MAC B -> ip_mac_conflict
        alerts = det.process(_pkt(
            src_ip="192.168.1.50",
            src_mac="00:11:22:33:44:99",
            op="request",
        ))
        rules = _rules(alerts)
        self.assertIn("ip_mac_conflict", rules)

    def test_rule4_duplicate_mac_claim(self):
        det = _make_detector()
        shared_mac = "00:aa:bb:cc:dd:01"
        self.assertEqual(det.process(_pkt(
            src_ip="192.168.1.60",
            src_mac=shared_mac,
            op="request",
        )), [])

        alerts = det.process(_pkt(
            src_ip="192.168.1.61",
            src_mac=shared_mac,
            op="request",
        ))
        rules = _rules(alerts)
        self.assertIn("duplicate_mac_claim", rules)

    def test_rule5_unexpected_mac_change(self):
        det = _make_detector()
        now = time.time()
        self.assertEqual(det.process(_pkt(
            src_ip="192.168.1.70",
            src_mac="00:11:22:33:44:70",
            op="request",
            ts=now - 2.0,
        )), [])

        alerts = det.process(_pkt(
            src_ip="192.168.1.70",
            src_mac="00:11:22:33:44:71",
            op="request",
            ts=now,
        ))
        rules = _rules(alerts)
        self.assertIn("mac_change", rules)

    def test_rule6_suspicious_and_gratuitous_arp_reply(self):
        det = _make_detector()
        # Standard unicast reply -> 0 alerts
        self.assertEqual(det.process(_pkt(
            src_ip="192.168.1.10",
            src_mac="11:22:33:44:55:66",
            dst_ip="192.168.1.20",
            dst_mac="77:88:99:aa:bb:cc",
            op="reply",
        )), [])

        # Gratuitous ARP reply (src_ip == dst_ip) -> gratuitous_arp
        alerts_grat = det.process(_pkt(
            src_ip="192.168.1.10",
            src_mac="11:22:33:44:55:66",
            dst_ip="192.168.1.10",
            dst_mac="ff:ff:ff:ff:ff:ff",
            op="reply",
        ))
        self.assertIn("gratuitous_arp", _rules(alerts_grat))

        # Broadcast ARP reply (src_ip != dst_ip, dst_mac == broadcast) -> suspicious_arp_reply
        alerts_bcast = det.process(_pkt(
            src_ip="192.168.1.10",
            src_mac="11:22:33:44:55:66",
            dst_ip="192.168.1.20",
            dst_mac="ff:ff:ff:ff:ff:ff",
            op="reply",
        ))
        self.assertIn("suspicious_arp_reply", _rules(alerts_bcast))

    def test_rule7_rate_threshold_boundaries(self):
        det = _make_detector()
        mac = "00:11:22:33:44:80"
        ip = "192.168.1.80"

        # Exactly 50 packets -> below >50 threshold, 0 rate alerts
        for _ in range(50):
            alerts = det.process(_pkt(src_ip=ip, src_mac=mac, op="request"))
            self.assertEqual(alerts, [])

        # 51st packet -> rate_threshold_low
        alerts_51 = det.process(_pkt(src_ip=ip, src_mac=mac, op="request"))
        self.assertIn("rate_threshold_low", _rules(alerts_51))

        # Advance to 201st packet -> rate_threshold_high
        for _ in range(149):
            det.process(_pkt(src_ip=ip, src_mac=mac, op="request"))
        alerts_201 = det.process(_pkt(src_ip=ip, src_mac=mac, op="request"))
        self.assertIn("rate_threshold_high", _rules(alerts_201))

        # Advance to 501st packet -> rate_threshold_critical
        for _ in range(299):
            det.process(_pkt(src_ip=ip, src_mac=mac, op="request"))
        alerts_501 = det.process(_pkt(src_ip=ip, src_mac=mac, op="request"))
        self.assertIn("rate_threshold_critical", _rules(alerts_501))


class TestMetricsEdgeCases(unittest.TestCase):
    """Verify FPR is not reported when dataset has no negative samples."""

    def test_fpr_none_without_negative_samples(self):
        results = [
            {"expected_detection": True, "actual_detected": True},
            {"expected_detection": True, "actual_detected": True},
        ]
        m = compute_detection_metrics(results)
        self.assertIsNone(m["false_positive_rate"])
