
"""Administrator-approved defensive response workflow.

No ARP spoofing or offensive packet generation is implemented here.
Responses are represented as safe actions and are only executed after
explicit administrator approval.
"""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
import json
from pathlib import Path
from typing import Any, Callable, Dict


class ResponseStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    DRY_RUN = "DRY_RUN"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


@dataclass
class ResponseRequest:
    request_id: str
    incident_id: str
    action: str
    target: Dict[str, Any]
    reason: str
    status: ResponseStatus = ResponseStatus.PENDING
    created_at: str = ""
    approved_by: str | None = None
    executed_at: str | None = None
    result: str | None = None
    approved_at: str | None = None
    rejected_at: str | None = None
    rejection_reason: str | None = None
    error: str | None = None
    execution_mode: str | None = None


SAFE_ACTIONS = {
    "ALERT_ADMIN",
    "MARK_DEVICE_UNTRUSTED",
    "ISOLATE_DEVICE",
    "REFRESH_ARP_BASELINE",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ResponseWorkflow:
    def __init__(
        self,
        path: str = "prevention/response_requests.json",
        executor: Callable[[ResponseRequest], str] | None = None,
    ):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.executor = executor or self._dry_run_executor
        self.requests: dict[str, ResponseRequest] = self._load()

    def _load(self) -> dict[str, ResponseRequest]:
        if not self.path.exists():
            return {}

        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))

            if not isinstance(raw, dict):
                return {}

            loaded = {}

            for key, value in raw.items():
                if not isinstance(value, dict):
                    continue

                data = dict(value)
                data["status"] = ResponseStatus(
                    data.get("status", "PENDING")
                )

                # Defaults keep older saved records compatible.
                data.setdefault("approved_at", None)
                data.setdefault("rejected_at", None)
                data.setdefault("rejection_reason", None)
                data.setdefault("error", None)
                data.setdefault("execution_mode", None)

                loaded[key] = ResponseRequest(**data)

            return loaded

        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            return {}

    def _save(self) -> None:
        self.path.write_text(
            json.dumps(
                {key: asdict(value) for key, value in self.requests.items()},
                indent=2,
                default=str,
            ),
            encoding="utf-8",
        )

    @staticmethod
    def _dry_run_executor(request: ResponseRequest) -> str:
        return f"DRY_RUN: {request.action} for {request.target}"

    def create_request(
        self,
        request_id: str,
        incident_id: str,
        action: str,
        target: Dict[str, Any],
        reason: str,
    ) -> ResponseRequest:

        if not request_id or not request_id.strip():
            raise ValueError("Request ID cannot be empty")

        if request_id in self.requests:
            raise ValueError(f"Duplicate response request ID: {request_id}")

        action = action.upper()

        if action not in SAFE_ACTIONS:
            raise ValueError(f"Unsupported defensive action: {action}")

        request = ResponseRequest(
            request_id=request_id,
            incident_id=incident_id,
            action=action,
            target=dict(target),
            reason=reason,
            created_at=_now(),
        )

        self.requests[request_id] = request
        self._save()
        return request

    def approve(self, request_id: str, admin: str) -> ResponseRequest:
        request = self._require(request_id)

        if request.status != ResponseStatus.PENDING:
            raise ValueError("Only pending requests can be approved")

        if not admin or not admin.strip():
            raise ValueError("Administrator identity cannot be empty")

        request.status = ResponseStatus.APPROVED
        request.approved_by = admin
        request.approved_at = _now()

        self._save()
        return request

    def reject(
        self,
        request_id: str,
        admin: str,
        reason: str | None = None,
    ) -> ResponseRequest:

        request = self._require(request_id)

        if request.status != ResponseStatus.PENDING:
            raise ValueError("Only pending requests can be rejected")

        if not admin or not admin.strip():
            raise ValueError("Administrator identity cannot be empty")

        request.status = ResponseStatus.REJECTED
        request.approved_by = admin
        request.rejected_at = _now()
        request.rejection_reason = reason

        self._save()
        return request

    def execute(self, request_id: str) -> ResponseRequest:
        request = self._require(request_id)

        if request.status != ResponseStatus.APPROVED:
            raise PermissionError(
                "Administrator approval is required before execution"
            )

        try:
            result = self.executor(request)

            if not isinstance(result, str):
                raise TypeError("Executor must return a string result")

            request.result = result
            request.executed_at = _now()

            if result.strip().upper().startswith("DRY_RUN:"):
                request.status = ResponseStatus.DRY_RUN
                request.execution_mode = "DRY_RUN"
            else:
                request.status = ResponseStatus.EXECUTED
                request.execution_mode = "EXECUTOR"

        except Exception as exc:
            request.status = ResponseStatus.FAILED
            request.error = str(exc)
            request.executed_at = _now()

        self._save()
        return request

    def _require(self, request_id: str) -> ResponseRequest:
        if request_id not in self.requests:
            raise KeyError(f"Unknown response request: {request_id}")

        return self.requests[request_id]
