
from dataclasses import dataclass, asdict
from typing import Optional
import json


@dataclass
class DetectionEvent:
    event_type: str
    severity: str
    reason: str
    affected_ip: str
    affected_mac: str
    timestamp: str

    rule: str = ""
    source: str = "rule"
    packet_id: int = -1
    packet_timestamp: Optional[str] = None
    detection_latency_ms: Optional[float] = None
    confidence: Optional[float] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def attacker_ip(self):
        return self.affected_ip

    @property
    def attacker_mac(self):
        return self.affected_mac

    def __getitem__(self, key):
        aliases = {
            "attacker_ip": "affected_ip",
            "attacker_mac": "affected_mac",
        }
        return self.to_dict()[aliases.get(key, key)]

    def get(self, key, default=None):
        aliases = {
            "attacker_ip": "affected_ip",
            "attacker_mac": "affected_mac",
        }
        return self.to_dict().get(aliases.get(key, key), default)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @staticmethod
    def from_dict(d: dict) -> "DetectionEvent":
        return DetectionEvent(**d)
