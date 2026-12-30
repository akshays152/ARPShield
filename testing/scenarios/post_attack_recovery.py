"""
Scenario J: Post-Attack Recovery Traffic (Post-Mitigation DRY_RUN)

Simulates legitimate ARP traffic after an attacker has been isolated
(DRY_RUN containment) and normal host-to-gateway communication resumes.
The detection engine should produce ZERO alerts.
"""

import random
from datetime import datetime, timedelta
from typing import Optional

from .base import (
    BaseScenario, ScenarioResult, make_packet,
    GATEWAY_IP, GATEWAY_MAC, NORMAL_HOSTS, ALL_HOSTS, BROADCAST_MAC,
)


class PostAttackRecoveryScenario(BaseScenario):
    name = "post_attack_recovery"
    description = (
        "Post-mitigation recovery traffic with attacker isolated and "
        "legitimate baseline ARP exchanges restored."
    )

    def generate(
        self,
        base_time: Optional[datetime] = None,
        num_packets: int = 30,
        seed: int = 99,
    ) -> ScenarioResult:
        rng = random.Random(seed)
        t = base_time or datetime.now()
        packets = []
        host_ips = list(NORMAL_HOSTS.keys())

        for i in range(num_packets):
            t += timedelta(seconds=rng.uniform(1.0, 3.0))
            if i % 2 == 0:
                src_ip = rng.choice(host_ips)
                packets.append(make_packet(
                    timestamp=t,
                    sender_ip=src_ip,
                    sender_mac=NORMAL_HOSTS[src_ip],
                    target_ip=GATEWAY_IP,
                    target_mac=BROADCAST_MAC,
                    operation="request",
                    label="normal",
                ))
            else:
                dst_ip = rng.choice(host_ips)
                packets.append(make_packet(
                    timestamp=t,
                    sender_ip=GATEWAY_IP,
                    sender_mac=GATEWAY_MAC,
                    target_ip=dst_ip,
                    target_mac=NORMAL_HOSTS[dst_ip],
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
            tags=["recovery", "post_mitigation", "true_negative"],
        )
