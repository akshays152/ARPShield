
"""Persistent, simulated mitigation and recovery for ARPShield.

All actions are DRY_RUN only. No host network configuration is modified.
Active simulated containment records and an append-only audit log persist
across application restarts.
"""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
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
    """Manage persistent simulated defensive actions."""

    SAFE_ACTIONS = {
        "ALERT_ADMIN",
        "MARK_DEVICE_UNTRUSTED",
        "ISOLATE_DEVICE",
    }

    def __init__(
        self,
        dry_run: bool = True,
        state_path: str = "prevention/active_containments.json",
        audit_path: str = "prevention/mitigation_audit.jsonl",
    ):
        if not dry_run:
            raise RuntimeError(
                "Live mitigation is disabled. "
                "Only DRY_RUN mode is supported."
            )

        self.dry_run = True
        self.state_path = Path(state_path)
        self.audit_path = Path(audit_path)

        self.state_path.parent.mkdir(
            parents=True, exist_ok=True
        )
        self.audit_path.parent.mkdir(
            parents=True, exist_ok=True
        )

        self.active_containments = self._load_state()

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _target_key(
        target: Dict[str, Optional[str]]
    ) -> str:
        mac = (target.get("mac") or "").lower()
        ip = target.get("ip") or ""
        return f"{mac}|{ip}"

    def _load_state(self) -> Dict[str, Dict[str, Any]]:
        if not self.state_path.exists():
            return {}

        try:
            data = json.loads(
                self.state_path.read_text(encoding="utf-8")
            )

            if not isinstance(data, dict):
                raise ValueError("Invalid containment state format")

            return data

        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(
                f"Could not load containment state: {exc}"
            ) from exc

    def _save_state(self) -> None:
        temporary_path = self.state_path.with_suffix(
            self.state_path.suffix + ".tmp"
        )

        temporary_path.write_text(
            json.dumps(
                self.active_containments,
                indent=2,
            ),
            encoding="utf-8",
        )

        temporary_path.replace(self.state_path)

    def _audit(
        self,
        result: MitigationResult,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Append an auditable record of the operation."""

        record = result.to_dict()
        record["details"] = details or {}

        with self.audit_path.open(
            "a",
            encoding="utf-8",
        ) as file:
            file.write(
                json.dumps(record, sort_keys=True) + "\n"
            )

    def read_audit(self) -> list[Dict[str, Any]]:
        """Read persisted mitigation and recovery history."""

        if not self.audit_path.exists():
            return []

        records = []

        for line in self.audit_path.read_text(
            encoding="utf-8"
        ).splitlines():
            if line.strip():
                records.append(json.loads(line))

        return records

    def apply(
        self,
        action: str,
        target: Dict[str, Optional[str]],
    ) -> MitigationResult:
        """Record a simulated defensive action."""

        action = action.upper()

        if action not in self.SAFE_ACTIONS:
            raise ValueError(
                f"Unsupported mitigation action: {action}"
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
            key = self._target_key(target_copy)

            self.active_containments[key] = {
                "target": target_copy,
                "started_at": timestamp,
                "mode": "DRY_RUN",
            }

            self._save_state()

            message = (
                "DRY_RUN: Simulated containment recorded; "
                "no network configuration changed."
            )

        result = MitigationResult(
            action=action,
            status="DRY_RUN",
            target=target_copy,
            timestamp=timestamp,
            message=message,
        )

        self._audit(result)
        return result

    def recover(
        self,
        target: Dict[str, Optional[str]],
    ) -> MitigationResult:
        """Clear a simulated containment record and audit recovery."""

        key = self._target_key(target)
        timestamp = self._timestamp()
        target_copy = dict(target)

        if key not in self.active_containments:
            result = MitigationResult(
                action="RECOVER_DEVICE",
                status="NOT_FOUND",
                target=target_copy,
                timestamp=timestamp,
                message=(
                    "No active simulated containment record "
                    "exists for this target."
                ),
            )

            self._audit(result)
            return result

        del self.active_containments[key]
        self._save_state()

        result = MitigationResult(
            action="RECOVER_DEVICE",
            status="DRY_RUN",
            target=target_copy,
            timestamp=timestamp,
            message=(
                "DRY_RUN: Simulated containment record cleared. "
                "Actual device or network recovery has not been verified."
            ),
        )

        self._audit(result)
        return result

    def is_contained(
        self,
        target: Dict[str, Optional[str]],
    ) -> bool:
        """Check persistent simulated containment state."""

        return self._target_key(target) in self.active_containments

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
