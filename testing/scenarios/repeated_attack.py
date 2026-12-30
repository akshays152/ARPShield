"""
Scenario I: Repeated Multi-Vector Attack Sequence

Simulates an attacker launching repeated waves of ARP spoofing:
  - Wave 1: Gateway impersonation
  - Brief pause
  - Wave 2: Duplicate IP claim + high-rate ARP burst
Verifies that the detection engine continues flagging repeated attacks.
"""

import random
from datetime import datetime, timedelta
from typing import Optional

from .base import (
    BaseScenario, ScenarioResult, make_packet,
    GATEWAY_IP, NORMAL_HOSTS, BROADCAST_MAC,
)


class RepeatedAttackScenario(BaseScenario):
    name = "repeated_attack"
    description = (
        "Repeated multi-wave ARP spoofing combining gateway "
        "impersonation and high-frequency ARP bursts."
    )

    def generate(
        self,
        base_time: Optional[datetime] = None,
        seed: int = 42,
    ) -> ScenarioResult:
        rng = random.Random(seed)
        t = base_time or datetime.now()
        packets = []

        attacker_mac = "ca:fe:ba:be:00:01"
        host_ips = list(NORMAL_HOSTS.keys())

        # Baseline
        for ip in host_ips[:3]:
            t += timedelta(seconds=1.0)
            packets.append(make_packet(
                timestamp=t,
                sender_ip=ip,
                sender_mac=NORMAL_HOSTS[ip],
                target_ip=GATEWAY_IP,
                target_mac=BROADCAST_MAC,
                operation="request",
                label="normal",
            ))

        # Wave 1: gateway impersonation
        for _ in range(10):
            t += timedelta(seconds=0.2)
            target_ip = rng.choice(host_ips)
            packets.append(make_packet(
                timestamp=t,
                sender_ip=GATEWAY_IP,
                sender_mac=attacker_mac,
                target_ip=target_ip,
                target_mac=NORMAL_HOSTS[target_ip],
                operation="reply",
                label="gateway_spoofing",
            ))

        # Lull
        t += timedelta(seconds=3.0)

        # Wave 2: duplicate IP + rapid flood
        for i in range(60):
            t += timedelta(milliseconds=15)
            spoof_ip = f"192.168.1.{10 + (i % 4)}"
            packets.append(make_packet(
                timestamp=t,
                sender_ip=spoof_ip,
                sender_mac=attacker_mac,
                target_ip=GATEWAY_IP,
                target_mac=BROADCAST_MAC,
                operation="request",
                label="repeated_attack",
            ))

        return ScenarioResult(
            scenario_name=self.name,
            description=self.description,
            expected_detection=True,
            expected_severity="CRITICAL",
            expected_event_types=[
                "gateway_impersonation",
                "duplicate_mac_claim",
                "rate_threshold_low",
            ],
            packets=packets,
            is_attack=True,
            tags=["repeated_attack", "multi_vector", "true_positive"],
        )
