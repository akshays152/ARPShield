
"""Person-4 defensive response service.

Consumes DetectionEvent objects or alert dictionaries from Person 2.

Detection severity remains authoritative. All mitigation actions require
administrator approval and are executed in DRY_RUN mode only.
"""

from dataclasses import asdict, is_dataclass
from typing import Any, Dict
from uuid import uuid4

from .incident_logger import IncidentLogger
from .mitigation import MitigationController
from .response_workflow import ResponseWorkflow
from .trusted_devices import TrustedDeviceStore


class RiskResponseService:
    def __init__(
        self,
        trusted_path: str = "prevention/trusted_devices.json",
        incident_path: str = "prevention/incidents.jsonl",
        response_path: str = "prevention/response_requests.json",
        containment_path: str = "prevention/active_containments.json",
        mitigation_audit_path: str = "prevention/mitigation_audit.jsonl",
    ):
        self.trusted = TrustedDeviceStore(trusted_path)
        self.incidents = IncidentLogger(incident_path)

        self.mitigation = MitigationController(
            dry_run=True,
            state_path=containment_path,
            audit_path=mitigation_audit_path,
        )

        self.responses = ResponseWorkflow(
            response_path,
            executor=self._execute_response,
        )

    @staticmethod
    def _response_action(severity: str) -> str | None:
        """Map Person-2 severity labels to defensive actions."""

        severity = str(severity).strip().upper()

        if severity in {"CRITICAL", "HIGH"}:
            return "ISOLATE_DEVICE"

        if severity == "MEDIUM":
            return "MARK_DEVICE_UNTRUSTED"

        if severity in {"LOW", "INFO"}:
            return "ALERT_ADMIN"

        return None

    def _execute_response(self, request) -> str:
        """Execute an approved simulated defensive response."""

        result = self.mitigation.apply(
            action=request.action,
            target=request.target,
        )

        return result.message

    @staticmethod
    def _normalise_detection(detection: Any) -> Dict[str, Any]:
        """Convert a DetectionEvent or alert dictionary to one format."""

        if isinstance(detection, dict):
            data = dict(detection)

        elif is_dataclass(detection):
            data = asdict(detection)

        elif hasattr(detection, "to_dict"):
            data = detection.to_dict()

        else:
            raise TypeError(
                "Detection must be a dictionary or a DetectionEvent "
                "with a to_dict() method."
            )

        if not isinstance(data, dict):
            raise TypeError("Detection data must be a dictionary.")

        return data

    def process_detection(self, detection: Any) -> Dict[str, Any]:
        """Process one detection event received from Person 2."""

        data = self._normalise_detection(detection)

        severity = data.get("severity")
        event_type = data.get("event_type")
        reason = data.get("reason", "")

        if not severity or not event_type:
            raise ValueError(
                "Detection must contain severity and event_type."
            )

        device_mac = (
            data.get("affected_mac")
            or data.get("attacker_mac")
        )

        device_ip = (
            data.get("affected_ip")
            or data.get("victim_ip")
            or data.get("attacker_ip")
        )

        trusted = False

        if device_mac:
            trusted = self.trusted.is_trusted(
                device_mac,
                device_ip,
            )

        detection_id = (
            data.get("alert_id")
            or data.get("detection_id")
            or str(data.get("packet_id", ""))
        )

        additional_info = {
            "rule": data.get("rule"),
            "evidence": data.get("evidence", {}),
            "recommended_action": data.get("recommended_action"),
            "timestamp": data.get("timestamp"),
        }

        incident = self.incidents.log(
            incident_type=str(event_type),
            severity=str(severity),
            details={
                "detection_id": detection_id,
                "device_mac": device_mac,
                "device_ip": device_ip,
                "trusted_device": trusted,
                "reason": reason,
                "event_type": str(event_type),
                "additional_info": additional_info,
            },
        )

        action = self._response_action(str(severity))
        response = None

        if action:
            response = self.responses.create_request(
                request_id=f"resp-{uuid4().hex}",
                incident_id=incident["timestamp"],
                action=action,
                target={
                    "mac": device_mac,
                    "ip": device_ip,
                },
                reason=str(reason),
            )

        return {
            "detection": data,
            "incident": incident,
            "response_request": (
                asdict(response) if response else None
            ),
        }
