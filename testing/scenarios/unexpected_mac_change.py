"""
Scenario H: Unexpected MAC Change

A host initially communicates using its established MAC address, then
unexpectedly switches to a different MAC address within the detector's
mac_change_window, triggering mac_change and ip_mac_conflict rules.
"""

import random
from datetime import datetime, timedelta
from typing import Optional

from .base import (
    BaseScenario, ScenarioResult, make_packet,
    GATEWAY_IP, GATEWAY_MAC, NORMAL_HOSTS, BROADCAST_MAC,
)


class UnexpectedMACChangeScenario(BaseScenario):
    name = "unexpected_mac_change"
    description = (
        "Established host abruptly changes its MAC address within "
        "the mac_change_window without baseline authorization."
    )

    def generate(
        self,
        base_time: Optional[datetime] = None,
        seed: int = 42,
    ) -> ScenarioResult:
        rng = random.Random(seed)
        t = base_time or datetime.now()
        packets = []

        victim_ip = "192.168.1.12"
        original_mac = NORMAL_HOSTS[victim_ip]
        rogue_mac = "de:ad:be:ef:12:99"

        # Phase 1: normal requests from original MAC
        for _ in range(8):
            t += timedelta(seconds=rng.uniform(0.5, 1.5))
            packets.append(make_packet(
                timestamp=t,
                sender_ip=victim_ip,
                sender_mac=original_mac,
                target_ip=GATEWAY_IP,
                target_mac=BROADCAST_MAC,
                operation="request",
                label="normal",
            ))

        # Phase 2: sudden MAC change within window
        for _ in range(10):
            t += timedelta(seconds=rng.uniform(0.2, 0.8))
            packets.append(make_packet(
                timestamp=t,
                sender_ip=victim_ip,
                sender_mac=rogue_mac,
                target_ip=GATEWAY_IP,
                target_mac=GATEWAY_MAC,
                operation="reply",
                label="unexpected_mac_change",
            ))

        return ScenarioResult(
            scenario_name=self.name,
            description=self.description,
            expected_detection=True,
            expected_severity="HIGH",
            expected_event_types=["mac_change", "ip_mac_conflict"],
            packets=packets,
            is_attack=True,
            tags=["mac_change", "conflict", "true_positive"],
        )
