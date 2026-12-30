"""
Scenario G: Legitimate New Host / Baseline-Consistent ARP Traffic

A newly connected host (not yet in static trusted_baseline.json, with no
prior conflicting MAC) joins the network and performs standard ARP
request/reply exchanges.  The detection engine should produce ZERO alerts.
"""

import random
from datetime import datetime, timedelta
from typing import Optional

from .base import (
    BaseScenario, ScenarioResult, make_packet,
    GATEWAY_IP, GATEWAY_MAC, NORMAL_HOSTS, BROADCAST_MAC,
)


class LegitimateNewHostScenario(BaseScenario):
    name = "legitimate_new_host"
    description = (
        "Legitimate new host joining the LAN with consistent IP-MAC "
        "mapping and standard ARP request/reply behaviour."
    )

    def generate(
        self,
        base_time: Optional[datetime] = None,
        num_packets: int = 24,
        seed: int = 42,
    ) -> ScenarioResult:
        rng = random.Random(seed)
        t = base_time or datetime.now()
        packets = []

        new_ip = "192.168.1.30"
        new_mac = "00:11:22:33:44:30"
        peer_ip = "192.168.1.11"
        peer_mac = NORMAL_HOSTS[peer_ip]

        for i in range(num_packets):
            t += timedelta(seconds=rng.uniform(0.8, 3.0))
            if i % 2 == 0:
                target_ip = GATEWAY_IP if i % 4 == 0 else peer_ip
                packets.append(make_packet(
                    timestamp=t,
                    sender_ip=new_ip,
                    sender_mac=new_mac,
                    target_ip=target_ip,
                    target_mac=BROADCAST_MAC,
                    operation="request",
                    label="normal",
                ))
            else:
                responder_ip = GATEWAY_IP if (i - 1) % 4 == 0 else peer_ip
                responder_mac = GATEWAY_MAC if responder_ip == GATEWAY_IP else peer_mac
                packets.append(make_packet(
                    timestamp=t,
                    sender_ip=responder_ip,
                    sender_mac=responder_mac,
                    target_ip=new_ip,
                    target_mac=new_mac,
                    operation="reply",
                    label="normal",
                ))

        return ScenarioResult(
            scenario_name=self.name,
            description=self.description,
            expected_detection=False,
            expected_severity="NONE",
            expected_event_types=[],
            packets=packets,
            is_attack=False,
            tags=["normal", "new_host", "true_negative"],
        )
