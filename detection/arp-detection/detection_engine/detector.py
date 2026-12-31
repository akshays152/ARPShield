import time
from datetime import datetime, timezone

from detection_engine.baseline_manager import BaselineManager
from detection_engine.arp_table import ARPTable
from detection_engine.events import DetectionEvent
from detection_engine.rules import (
    conflict_rule, gateway_rule, baseline_rule, duplicate_rule,
    mac_change_rule, suspicious_reply_rule, rate_threshold_rule,
)
from detection_engine.rules.rate_threshold_rule import RateTracker


class DetectionContext:
    def __init__(self, baseline_path="config/trusted_baseline.json"):
        self.baseline = BaselineManager(baseline_path)
        self.arp_table = ARPTable()
        self.rate_tracker = RateTracker(window=1.0)
        self.last_alert = {}   # <-- ADD THIS: (rule, ip, mac) -> timestamp


class ARPSpoofDetector:
    RULES = [
        gateway_rule.check,
        conflict_rule.check,
        baseline_rule.check,
        duplicate_rule.check,
        mac_change_rule.check,
        suspicious_reply_rule.check,
        rate_threshold_rule.check,
    ]

    def __init__(self, baseline_path="config/trusted_baseline.json"):
        self.ctx = DetectionContext(baseline_path)

    def _normalize_packet(self, packet):
        required = ["timestamp", "src_mac", "src_ip", "dst_mac", "dst_ip", "op"]
        missing = [k for k in required if k not in packet]
        if missing:
            raise ValueError(f"Packet missing required keys: {missing}")
        return {
            **packet,
            "src_mac": packet["src_mac"].lower(),
            "dst_mac": packet["dst_mac"].lower(),
            "op": str(packet["op"]).lower(),
        }

    def _to_event(self, alert, packet, latency_ms):
        ts = packet.get("timestamp", time.time())
        if isinstance(ts, (int, float)):
            iso = datetime.fromtimestamp(ts, timezone.utc).isoformat()
        else:
            iso = str(ts)

        return DetectionEvent(
            event_type=alert.get("event_type", alert["rule"]),
            severity=alert["severity"],
            reason=alert["reason"],
            affected_ip=(
                alert.get("affected_ip")
                or alert.get("victim_ip")
                or packet["src_ip"]
            ),
            affected_mac=(
                alert.get("affected_mac")
                or alert.get("attacker_mac")
                or packet["src_mac"]
            ).lower(),
            timestamp=iso,
            rule=alert["rule"],
            source="rule",
            packet_id=packet.get("packet_id", -1),
            packet_timestamp=iso,
            detection_latency_ms=latency_ms,
        )

    def process(self, packet):
        """
        packet: dict with keys
            timestamp, src_mac, src_ip, dst_mac, dst_ip, op
        Returns: list[DetectionEvent]
        """
        packet = self._normalize_packet(packet)

        start = time.perf_counter()

        self.ctx.arp_table.update(
            packet["src_ip"], packet["src_mac"], packet.get("timestamp")
        )

        events = []
        for rule in self.RULES:
            alert = rule(packet, self.ctx)
            if alert:
                latency_ms = (time.perf_counter() - start) * 1000
                events.append(self._to_event(alert, packet, latency_ms))
        return events
