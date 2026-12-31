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

    COOLDOWN_SECONDS = 10   # <-- ADD THIS

    def __init__(self, baseline_path="config/trusted_baseline.json"):
        self.ctx = DetectionContext(baseline_path)

    def _is_duplicate(self, alert, packet):   # <-- ADD THIS METHOD
        key = (alert["rule"], packet["src_ip"], packet["src_mac"])
        now = packet.get("timestamp", time.time())
        last = self.ctx.last_alert.get(key)
        if last is not None and now - last < self.COOLDOWN_SECONDS:
            return True
        self.ctx.last_alert[key] = now
        return False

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
            if alert and not self._is_duplicate(alert, packet):
                latency_ms = (time.perf_counter() - start) * 1000
                events.append(self._to_event(alert, packet, latency_ms))
        return events
