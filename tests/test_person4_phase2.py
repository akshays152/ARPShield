
from prevention.response_workflow import (
    ResponseWorkflow,
    ResponseStatus,
)
from prevention.mitigation import MitigationController


def test_approval_and_dry_run_workflow(tmp_path):
    path = tmp_path / "responses.json"
    mitigation = MitigationController(dry_run=True)

    workflow = ResponseWorkflow(
        str(path),
        executor=lambda request: mitigation.apply(
            request.action,
            request.target,
        ).message,
    )

    target = {
        "mac": "AA:BB:CC:DD:EE:FF",
        "ip": "192.168.1.10",
    }

    request = workflow.create_request(
        "test-1",
        "incident-1",
        "ISOLATE_DEVICE",
        target,
        "Test containment",
    )

    assert request.status == ResponseStatus.PENDING

    # Execution must be blocked before approval.
    try:
        workflow.execute("test-1")
        assert False, "Execution should require approval"
    except PermissionError:
        pass

    workflow.approve("test-1", "test-admin")

    assert workflow.requests["test-1"].status == (
        ResponseStatus.APPROVED
    )

    result = workflow.execute("test-1")

    assert result.status == ResponseStatus.DRY_RUN
    assert result.execution_mode == "DRY_RUN"
    assert mitigation.is_contained(target)


def test_duplicate_request_id_is_rejected(tmp_path):
    workflow = ResponseWorkflow(
        str(tmp_path / "responses.json")
    )

    workflow.create_request(
        "duplicate-test",
        "incident-1",
        "ALERT_ADMIN",
        {},
        "First request",
    )

    try:
        workflow.create_request(
            "duplicate-test",
            "incident-2",
            "ALERT_ADMIN",
            {},
            "Duplicate request",
        )
        assert False, "Duplicate ID should be rejected"
    except ValueError:
        pass


def test_rejected_request_records_reason(tmp_path):
    workflow = ResponseWorkflow(
        str(tmp_path / "responses.json")
    )

    workflow.create_request(
        "reject-test",
        "incident-2",
        "ALERT_ADMIN",
        {},
        "Test rejection",
    )

    result = workflow.reject(
        "reject-test",
        "test-admin",
        "Not required",
    )

    assert result.status == ResponseStatus.REJECTED
    assert result.rejection_reason == "Not required"
    assert result.rejected_at is not None


def test_failed_executor_is_recorded(tmp_path):
    def failing_executor(request):
        raise RuntimeError("Simulated executor failure")

    workflow = ResponseWorkflow(
        str(tmp_path / "responses.json"),
        executor=failing_executor,
    )

    workflow.create_request(
        "failure-test",
        "incident-3",
        "ALERT_ADMIN",
        {},
        "Test failure",
    )

    workflow.approve("failure-test", "test-admin")
    result = workflow.execute("failure-test")

    assert result.status == ResponseStatus.FAILED
    assert result.error == "Simulated executor failure"
