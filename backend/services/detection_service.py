
import sys
import uuid
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DETECTION_ROOT = PROJECT_ROOT / "detection" / "arp-detection"

if str(DETECTION_ROOT) not in sys.path:
    sys.path.insert(0, str(DETECTION_ROOT))

from detection_engine.detector import ARPSpoofDetector


class DetectionService:
    """Connects the updated rule-based detector to the Flask backend."""

    def __init__(self, gateway_ips=None, backend_url=None):
        baseline_path = (
            DETECTION_ROOT / "config" / "trusted_baseline.json"
        )

        self.detector = ARPSpoofDetector(
            baseline_path=str(baseline_path)
        )

        self.gateway_ips = gateway_ips or []

        self.backend_url = (
            backend_url
            or "http://127.0.0.1:5000/api/alerts/"
        )

        self.session = requests.Session()

    def process_packet(
        self,
        timestamp,
        source_ip,
        source_mac,
        target_ip,
        target_mac,
        operation,
        interface="unknown",
        packet_size=42
    ):
        packet = {
            "timestamp": timestamp.timestamp()
            if hasattr(timestamp, "timestamp")
            else timestamp,
            "src_ip": source_ip,
            "src_mac": source_mac.lower(),
            "dst_ip": target_ip,
            "dst_mac": target_mac.lower(),
            "op": str(operation).lower(),
            "interface": interface,
            "packet_size": packet_size
        }

        detections = self.detector.process(packet)

        for detection in detections:
            self._send_detection(detection, packet)

        return detections

    def _send_detection(self, detection, packet):
        payload = {
            "detection_id": str(uuid.uuid4()),
            "event_type": detection.event_type,
            "severity": detection.severity.upper(),
            "reason": detection.reason,
            "timestamp": detection.timestamp,
            "affected_device": {
                "mac": detection.affected_mac,
                "ip": detection.affected_ip
            },
            "additional_info": {
                "rule": detection.rule,
                "source": detection.source,
                "victim_ip": detection.affected_ip,
                "packet_timestamp": detection.packet_timestamp,
                "detection_latency_ms": detection.detection_latency_ms
            },
            "source_packet": packet
        }

        try:
            response = self.session.post(
                self.backend_url,
                json=payload,
                timeout=5
            )

            if response.status_code not in (200, 201):
                print(
                    f"Backend alert error: HTTP "
                    f"{response.status_code}: {response.text}"
                )

        except requests.RequestException as error:
            print(f"Could not send detection to backend: {error}")
