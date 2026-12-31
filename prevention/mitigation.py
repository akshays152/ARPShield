
"""Controlled and reversible mitigation layer for ARPShield.

All mitigation and recovery actions are simulated.
No host network configuration is modified.
Live network containment is disabled.
"""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional


@dataclass
class MitigationResult:
    """Result of a mitigation or recovery operation."""

    action: str
    status: str
    target: Dict[str, Optional[str]]
    timestamp: str
    message: str
    reversible: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MitigationController:
    """Execute simulated defensive actions."""

    SAFE_ACTIONS = {
        "ALERT_ADMIN",
        "MARK_DEVICE_UNTRUSTED",
        "ISOLATE_DEVICE",
    }

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run
        self.active_containments: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _target_key(
        target: Dict[str, Optional[str]]
    ) -> str:
        mac = target.get("mac") or ""
        ip = target.get("ip") or ""
        return f"{mac.lower()}|{ip}"

    def apply(
        self,
        action: str,
        target: Dict[str, Optional[str]],
    ) -> MitigationResult:
        """Apply a simulated defensive action."""

        if action not in self.SAFE_ACTIONS:
            raise ValueError(
                f"Unsupported mitigation action: {action}"
            )

        if not self.dry_run:
            raise RuntimeError(
                "Live mitigation is disabled. "
                "Only DRY_RUN actions are supported."
            )

        timestamp = self._timestamp()
        target_copy = dict(target)

        if action == "ALERT_ADMIN":
            message = (
                "DRY_RUN: Administrator alert simulated; "
                "no external notification was sent."
            )

        elif action == "MARK_DEVICE_UNTRUSTED":
            message = (
                "DRY_RUN: Device marked for untrusted handling; "
                "no persistent trust configuration was changed."
            )

        else:
            # ISOLATE_DEVICE: simulated containment only.
            key = self._target_key(target)

            self.active_containments[key] = {
                "target": target_copy,
                "started_at": timestamp,
                "mode": "DRY_RUN",
            }

            message = (
                "DRY_RUN: Containment recorded; "
                "no network configuration changed."
            )

        return MitigationResult(
            action=action,
            status="DRY_RUN",
            target=target_copy,
            timestamp=timestamp,
            message=message,
        )

    def recover(
        self,
        target: Dict[str, Optional[str]],
    ) -> MitigationResult:
        """Clear a simulated containment record."""

        key = self._target_key(target)
        timestamp = self._timestamp()
        target_copy = dict(target)

        if key not in self.active_containments:
            return MitigationResult(
                action="RECOVER_DEVICE",
                status="NOT_FOUND",
                target=target_copy,
                timestamp=timestamp,
                message=(
                    "No active simulated containment record "
                    "exists for this target."
                ),
            )

        del self.active_containments[key]

        return MitigationResult(
            action="RECOVER_DEVICE",
            status="DRY_RUN",
            target=target_copy,
            timestamp=timestamp,
            message=(
                "DRY_RUN: Simulated containment record cleared. "
                "Actual device or network recovery has not been verified."
            ),
        )

    def is_contained(
        self,
        target: Dict[str, Optional[str]],
    ) -> bool:
        """Check whether a simulated containment record exists."""

        return (
            self._target_key(target)
            in self.active_containments
        )

    def monitor(
        self,
        target: Dict[str, Optional[str]],
        before_rate: float,
        after_rate: float,
        reduction_threshold: float = 20.0,
    ):
        """Evaluate supplied before/after traffic observations."""

        from prevention.monitoring import MitigationMonitor

        monitor = MitigationMonitor(
            reduction_threshold=reduction_threshold
        )

        return monitor.evaluate(
            target=target,
            before_rate=before_rate,
            after_rate=after_rate,
        )
