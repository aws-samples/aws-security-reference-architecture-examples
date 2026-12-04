"""Unit tests for the `check_members` verification window (#415).

No AWS calls are made: the GuardDuty client is a fake, `sleep` is replaced by a counter, and
`monotonic` by a fake clock the sleeps advance.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lambda_module import load_lambda_module  # noqa: E402
from member_batches_fake import account_records  # noqa: E402

SRC = "aws_sra_examples/solutions/guardduty/guardduty_org/lambda/src"


@pytest.fixture
def guardduty(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    module = load_lambda_module(SRC, "guardduty", "sra_guardduty_org_guardduty_cm")
    module.sleeps = []
    module.clock = 0.0

    def fake_sleep(seconds: float) -> None:
        module.sleeps.append(seconds)
        module.clock += seconds

    monkeypatch.setattr(module, "sleep", fake_sleep)
    monkeypatch.setattr(module, "monotonic", lambda: module.clock)
    return module


class FakeListMembers:
    """list_members paginator whose member set grows according to `member_counts`, one entry per poll."""

    def __init__(self, accounts: list, member_counts: list) -> None:
        self.accounts = accounts
        self.member_counts = member_counts
        self.polls = 0

    def get_paginator(self, name: str):  # noqa: ANN201
        assert name == "list_members"
        return self

    def paginate(self, DetectorId: str):  # noqa: N803, ANN201
        self.polls += 1
        # A removed or broken loop limit must fail the test run, not hang it: CI has no job timeout.
        assert self.polls <= 200, "check_members did not stop polling"
        count = self.member_counts[min(self.polls - 1, len(self.member_counts) - 1)]
        members = [{"AccountId": account["AccountId"]} for account in self.accounts[:count]]
        return [{"Members": members[:25]}, {"Members": members[25:]}]


def test_all_members_present_returns_immediately(guardduty: ModuleType) -> None:
    accounts = account_records(53)
    client = FakeListMembers(accounts, [53])
    assert guardduty.check_members(client, "detector", accounts) == []
    assert client.polls == 1
    assert guardduty.sleeps == []


def test_association_bursts_past_any_progress_window_succeed(guardduty: ModuleType) -> None:
    """The #415 shape: 31 missing when the old 10-poll window closed, the rest 'a few minutes later'.

    The exact arrival times of the late members were not captured in the #415 run, so this trace is
    synthetic but strictly harder than that run: the count stalls for 13 polls (130 s) before the
    next burst. It fails on the old fixed 10-poll window and would also fail a 10-consecutive-polls-
    without-progress cutoff; it succeeds only if polling continues to the overall deadline.
    """
    accounts = account_records(53)
    counts = [1, 6, 12, 15, 18, 21, 22] + [22] * 12 + [40, 53]
    client = FakeListMembers(accounts, counts)
    assert guardduty.check_members(client, "detector", accounts) == []
    assert client.polls == len(counts)
    assert guardduty.sleeps == [guardduty.SLEEP_SECONDS] * (len(counts) - 1)


def test_gives_up_at_deadline_even_with_progress(guardduty: ModuleType) -> None:
    """One new member per poll must not extend polling past MAX_CHECK_MEMBER_SECONDS."""
    accounts = account_records(100)
    client = FakeListMembers(accounts, list(range(1, 101)))
    missing = guardduty.check_members(client, "detector", accounts)
    assert missing  # gave up before all 100 associated
    assert sum(guardduty.sleeps) == guardduty.MAX_CHECK_MEMBER_SECONDS
    assert client.polls == guardduty.MAX_CHECK_MEMBER_SECONDS // guardduty.SLEEP_SECONDS + 1


def test_stuck_account_fails_at_deadline(guardduty: ModuleType) -> None:
    """A genuinely stuck account fails at MAX_CHECK_MEMBER_SECONDS (300 s, was ~100 s before #429)."""
    accounts = account_records(53)
    client = FakeListMembers(accounts, [52])
    missing = guardduty.check_members(client, "detector", accounts)
    assert len(missing) == 1
    assert sum(guardduty.sleeps) == guardduty.MAX_CHECK_MEMBER_SECONDS
