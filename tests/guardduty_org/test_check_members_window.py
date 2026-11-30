"""Unit tests for the progress-aware `check_members` verification window (#415).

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
        count = self.member_counts[min(self.polls, len(self.member_counts) - 1)]
        self.polls += 1
        members = [{"AccountId": account["AccountId"]} for account in self.accounts[:count]]
        return [{"Members": members[:25]}, {"Members": members[25:]}]


def test_all_members_present_returns_immediately(guardduty: ModuleType) -> None:
    accounts = account_records(53)
    client = FakeListMembers(accounts, [53])
    assert guardduty.check_members(client, "detector", accounts) == []
    assert client.polls == 1
    assert guardduty.sleeps == []


def test_slow_association_with_plateaus_succeeds(guardduty: ModuleType) -> None:
    """The #415 failure: members kept arriving past the old 10-poll window, with multi-poll plateaus.

    Before the fix, check_members gave up after 10 polls and the stack rolled back even though
    the missing count was still decreasing.
    """
    accounts = account_records(53)
    counts = [1, 6, 12, 15, 18, 21, 22, 22, 22, 22, 30, 38, 38, 38, 45, 52, 52, 53]
    client = FakeListMembers(accounts, counts)
    assert guardduty.check_members(client, "detector", accounts) == []
    assert client.polls == len(counts)
    assert guardduty.sleeps == [guardduty.SLEEP_SECONDS] * (len(counts) - 1)


def test_gives_up_after_consecutive_polls_without_progress(guardduty: ModuleType) -> None:
    accounts = account_records(53)
    client = FakeListMembers(accounts, [10, 15, 22])  # stuck at 22 from the third poll on
    missing = guardduty.check_members(client, "detector", accounts)
    assert len(missing) == 31
    # 3 polls with progress + CHECK_ACCT_MEMBER_RETRIES without, and no sleep after the final poll
    assert client.polls == 3 + guardduty.CHECK_ACCT_MEMBER_RETRIES
    assert len(guardduty.sleeps) == client.polls - 1


def test_gives_up_at_overall_deadline_even_with_progress(guardduty: ModuleType) -> None:
    """One new member per poll must not extend polling past MAX_CHECK_MEMBER_SECONDS."""
    accounts = account_records(100)
    client = FakeListMembers(accounts, list(range(1, 101)))
    missing = guardduty.check_members(client, "detector", accounts)
    assert missing  # gave up before all 100 associated
    assert sum(guardduty.sleeps) <= guardduty.MAX_CHECK_MEMBER_SECONDS
    assert client.polls == guardduty.MAX_CHECK_MEMBER_SECONDS // guardduty.SLEEP_SECONDS + 1


def test_regression_never_associating_member_still_fails_in_about_100_seconds(guardduty: ModuleType) -> None:
    """A genuinely stuck account should fail in roughly the same time as before the fix."""
    accounts = account_records(53)
    client = FakeListMembers(accounts, [52])
    missing = guardduty.check_members(client, "detector", accounts)
    assert len(missing) == 1
    assert sum(guardduty.sleeps) == guardduty.CHECK_ACCT_MEMBER_RETRIES * guardduty.SLEEP_SECONDS
