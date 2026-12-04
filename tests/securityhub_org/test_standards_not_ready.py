"""Unit tests for handling the NOT_READY_FOR_UPDATES window on freshly enabled Security Hub (#414).

No AWS calls are made: the Security Hub client is a fake, and `sleep` is replaced by a counter.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lambda_module import load_lambda_module  # noqa: E402

SRC = "aws_sra_examples/solutions/securityhub/securityhub_org/lambda/src"
NOT_READY_MESSAGE = (
    "The request was rejected because an invalid or out-of-range value was supplied for an input parameter. "
    "StandardsSubscription(s) has StandardsControlsUpdatable: NOT_READY_FOR_UPDATES, please try later"
)


@pytest.fixture
def securityhub(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    module = load_lambda_module(SRC, "securityhub", "sra_securityhub_org_standards")
    module.sleeps = []
    monkeypatch.setattr(module, "sleep", module.sleeps.append)
    return module


class InvalidInputException(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.response = {"Error": {"Code": "InvalidInputException", "Message": message}}


class FakeSecurityHub:
    """batch_disable_standards fake raising the exceptions returned by `errors`, one per call."""

    exceptions = SimpleNamespace(InvalidInputException=InvalidInputException)

    def __init__(self, errors: list) -> None:
        self.errors = errors
        self.calls: list = []

    def batch_disable_standards(self, StandardsSubscriptionArns: list) -> dict:  # noqa: N803
        self.calls.append(StandardsSubscriptionArns)
        if len(self.calls) <= len(self.errors) and self.errors[len(self.calls) - 1] is not None:
            raise self.errors[len(self.calls) - 1]
        return {"StandardsSubscriptions": []}


def subscription(status: str = "READY", updatable: str | None = None) -> dict:
    item = {"StandardsArn": "arn:aws:securityhub:::standards/x", "StandardsSubscriptionArn": "arn:sub/x", "StandardsStatus": status}
    if updatable is not None:
        item["StandardsControlsUpdatable"] = updatable
    return item


def test_ready_but_not_updatable_is_not_ready_for_wait_loops(securityhub: ModuleType) -> None:
    """The #414 failure: StandardsStatus turns READY while controls are still NOT_READY_FOR_UPDATES."""
    subscriptions = [subscription("READY", "READY_FOR_UPDATES"), subscription("READY", "NOT_READY_FOR_UPDATES")]
    assert securityhub.all_standards_in_status(subscriptions, "READY", FakeSecurityHub([]), require_updatable=True) is False


def test_ready_and_updatable_is_ready(securityhub: ModuleType) -> None:
    """READY_FOR_UPDATES is the value the API returns once updatable (botocore enum: READY_FOR_UPDATES | NOT_READY_FOR_UPDATES)."""
    subscriptions = [subscription("READY", "READY_FOR_UPDATES"), subscription("READY", None)]  # field absent on older responses
    assert securityhub.all_standards_in_status(subscriptions, "READY", FakeSecurityHub([]), require_updatable=True) is True


def test_not_updatable_still_counts_as_ready_when_reading_state(securityhub: ModuleType) -> None:
    """Without require_updatable, NOT_READY_FOR_UPDATES must not hide an enabled standard (get_current_enabled_standards)."""
    subscriptions = [subscription("READY", "NOT_READY_FOR_UPDATES")]
    assert securityhub.all_standards_in_status(subscriptions, "READY", FakeSecurityHub([])) is True


def test_batch_disable_retries_through_the_not_ready_window(securityhub: ModuleType) -> None:
    client = FakeSecurityHub([InvalidInputException(NOT_READY_MESSAGE), InvalidInputException(NOT_READY_MESSAGE), None])
    response = securityhub.batch_disable_standards_with_wait(client, ["arn:sub/x"])
    assert response == {"StandardsSubscriptions": []}
    assert client.calls == [["arn:sub/x"]] * 3
    assert securityhub.sleeps == [securityhub.DISABLE_STANDARDS_SLEEP_SECONDS] * 2


def test_batch_disable_raises_when_the_window_outlasts_the_retries(securityhub: ModuleType) -> None:
    client = FakeSecurityHub([InvalidInputException(NOT_READY_MESSAGE)] * 20)
    with pytest.raises(InvalidInputException, match="NOT_READY_FOR_UPDATES"):
        securityhub.batch_disable_standards_with_wait(client, ["arn:sub/x"])
    assert len(client.calls) == securityhub.DISABLE_STANDARDS_RETRIES + 1


def test_batch_disable_raises_other_invalid_input_immediately(securityhub: ModuleType) -> None:
    client = FakeSecurityHub([InvalidInputException("The subscription does not exist")])
    with pytest.raises(InvalidInputException, match="does not exist"):
        securityhub.batch_disable_standards_with_wait(client, ["arn:sub/x"])
    assert len(client.calls) == 1
    assert securityhub.sleeps == []


class FakeSecurityHubStandards:
    """Fake for process_standards: enabled-standards pages evolve per call, disables can be rejected.

    `subscription_pages[i]` is returned by the i-th get_enabled_standards call (the last page
    repeats). `disable_errors[i]` is raised by the i-th batch_disable_standards call (None = succeed).
    """

    exceptions = SimpleNamespace(InvalidInputException=InvalidInputException, InvalidAccessException=type("InvalidAccessException", (Exception,), {}))

    def __init__(self, subscription_pages: list, disable_errors: list) -> None:
        self.subscription_pages = subscription_pages
        self.disable_errors = disable_errors
        self.get_calls = 0
        self.disable_calls: list = []
        self.enable_calls: list = []

    def get_paginator(self, name: str):  # noqa: ANN201
        assert name == "get_enabled_standards"
        return self

    def paginate(self):  # noqa: ANN201
        page = self.subscription_pages[min(self.get_calls, len(self.subscription_pages) - 1)]
        self.get_calls += 1
        return [{"StandardsSubscriptions": page}]

    def batch_disable_standards(self, StandardsSubscriptionArns: list) -> dict:  # noqa: N803
        self.disable_calls.append((StandardsSubscriptionArns, self.get_calls))
        error = self.disable_errors[min(len(self.disable_calls) - 1, len(self.disable_errors) - 1)]
        if error is not None:
            raise error
        return {"StandardsSubscriptions": []}

    def batch_enable_standards(self, StandardsSubscriptionRequests: list) -> dict:  # noqa: N803
        self.enable_calls.append(StandardsSubscriptionRequests)
        return {"StandardsSubscriptions": []}


def test_process_standards_disables_while_not_ready_for_updates(securityhub: ModuleType) -> None:
    """Review scenario on #428: FSBP and CIS just enabled (NOT_READY_FOR_UPDATES), template wants CIS off.

    get_current_enabled_standards runs during the window and must still see CIS as enabled; the
    wait loop in all_standards_ready holds until READY_FOR_UPDATES; the disable is rejected once
    by the race and must be retried, not swallowed by process_standard's except branch.
    """
    standard_dict = securityhub.get_standard_dictionary("111111111111", "us-east-1", "aws", "1.0.0", "1.2.0", "3.2.1", "5.0.0")

    def sub(standard: str, updatable: str) -> dict:
        return {
            "StandardsArn": standard_dict[standard]["standard_arn"],
            "StandardsSubscriptionArn": standard_dict[standard]["subscription_arn"],
            "StandardsStatus": "READY",
            "StandardsControlsUpdatable": updatable,
        }

    pages = [
        # get_current_enabled_standards: both standards still NOT_READY_FOR_UPDATES
        [sub("sbp", "NOT_READY_FOR_UPDATES"), sub("cis", "NOT_READY_FOR_UPDATES")],
        # all_standards_ready polls: one more NOT_READY poll, then updatable
        [sub("sbp", "NOT_READY_FOR_UPDATES"), sub("cis", "NOT_READY_FOR_UPDATES")],
        [sub("sbp", "READY_FOR_UPDATES"), sub("cis", "READY_FOR_UPDATES")],
    ]
    client = FakeSecurityHubStandards(pages, [InvalidInputException(NOT_READY_MESSAGE), None])
    standards_to_enable = {"sbp": True, "cis": False, "pci": False, "nist": False}

    securityhub.process_standards(client, standard_dict, standards_to_enable)

    # CIS was read as enabled during the window, and its disable retried through the rejection.
    # get_calls == 3 pins the ordering: the wait loop polled past the NOT_READY page (calls 2 and 3)
    # before the first disable was attempted.
    assert client.disable_calls == [([standard_dict["cis"]["subscription_arn"]], 3)] * 2
    # SBP stays enabled, PCI and NIST stay disabled: nothing else is enabled or disabled.
    assert client.enable_calls == []
