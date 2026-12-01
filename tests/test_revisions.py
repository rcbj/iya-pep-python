# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Policy revisions (iya-sts #2352): local mode never installs an older set,
keeps each document's highest revision, follows Policy-Revision on a 304,
reports policyRevision, and keeps its set through a 503."""

import asyncio
import logging
import random
import sys
import threading

import pytest

from iya_pep.access import Access
from iya_pep.config import PepConfig
from iya_pep.local import RESTORE_AGREEMENTS
from iya_pep.mode import Mode
from iya_pep.pep import Pep
from iya_pep.subject import Subject
from support import (
    APP,
    NAME,
    Scripted,
    caller_policy,
    key_file,
    local_stub,
    orders_policy,
    policy_answer,
    revised,
)


@pytest.fixture(autouse=True)
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def _config(stub, tag: str) -> PepConfig:
    configuration = PepConfig(NAME, Mode.LOCAL, key_file(tag), stub.base, APP)
    configuration.heartbeat_interval_ms = 1000
    return configuration


def _alice() -> Subject:
    return Subject.user("alice", {})


def _read() -> Access:
    return Access.of("read", "order", "42")


def _hold(stub, token: str, read_allowed: bool, revision: int | None) -> None:
    with stub.script.lock:
        stub.script.policies.clear()
        row = orders_policy(read_allowed)
        stub.script.policies.append(row if revision is None else revised(row, revision))
        stub.script.policy_token = token
        stub.script.policy_revision = revision


def test_an_older_revision_after_a_newer_one_is_refused_and_the_held_set_kept(caplog):
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-older"))
        try:
            pep.pull_now()
            assert pep.status().policy_revision == 5
            assert pep.decide(_alice(), _read()).is_permit()
            # A node that lags answers revision 4 under another token.
            with stub.script.lock:
                stub.script.policy_answers.append(policy_answer("p4", [revised(orders_policy(False), 4)], 4))
            with caplog.at_level(logging.WARNING, logger="iya_pep"):
                pep.pull_now()
            status = pep.status()
            assert status.policy_revision == 5
            assert status.sync_token == "p5"
            assert status.pull_failures == 0
            assert status.last_error == ""
            assert pep.decide(_alice(), _read()).is_permit()
            assert any("older policy set" in record.getMessage() for record in caplog.records)
        finally:
            pep.close()


def test_an_equal_revision_under_another_token_is_installed_and_adopts_the_token(caplog):
    """The service moves the token without a new revision for a description
    change or an orphan mark: refusing it would strand the PEP on a stale
    token."""
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-equal"))
        try:
            pep.pull_now()
            _hold(stub, "p5-described", True, 5)
            with caplog.at_level(logging.WARNING, logger="iya_pep"):
                pep.pull_now()
            status = pep.status()
            assert status.sync_token == "p5-described"
            assert status.policy_revision == 5
            assert status.pulls_changed == 2
            assert not [record for record in caplog.records if record.name == "iya_pep"]
            assert pep.decide(_alice(), _read()).is_permit()
            pep.pull_now()
            assert stub.seen("/xacml/pep/policies")[-1].header("If-None-Match") == '"p5-described"'
        finally:
            pep.close()


def test_an_older_revision_is_logged_once(caplog):
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-once"))
        try:
            pep.pull_now()
            # Fewer than RESTORE_AGREEMENTS, which would adopt it.
            with stub.script.lock:
                for _ in range(RESTORE_AGREEMENTS - 1):
                    stub.script.policy_answers.append(policy_answer("p4", [revised(orders_policy(False), 4)], 4))
            with caplog.at_level(logging.WARNING, logger="iya_pep"):
                for _ in range(RESTORE_AGREEMENTS - 1):
                    pep.pull_now()
            assert pep.status().sync_token == "p5"
            logged = [record for record in caplog.records if "older policy set" in record.getMessage()]
            assert len(logged) == 1
        finally:
            pep.close()


def test_a_newer_revision_is_installed():
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-newer"))
        try:
            pep.pull_now()
            _hold(stub, "p6", False, 6)
            pep.pull_now()
            assert pep.status().policy_revision == 6
            assert pep.status().sync_token == "p6"
            assert not pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_a_304_with_a_higher_policy_revision_raises_the_held_one_and_a_lower_does_not_lower_it():
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-304"))
        try:
            pep.pull_now()
            with stub.script.lock:
                stub.script.policy_revision = 9
            pep.pull_now()
            assert stub.seen("/xacml/pep/policies")[-1].header("If-None-Match") == '"p5"'
            assert pep.status().policy_revision == 9
            assert pep.status().sync_token == "p5"
            assert pep.status().pulls_changed == 1
            with stub.script.lock:
                stub.script.policy_answers.append(Scripted(304, None, [("ETag", '"p5"'), ("Policy-Revision", "7")]))
            pep.pull_now()
            assert pep.status().policy_revision == 9
            # And a set at a revision between the two is now older than held.
            with stub.script.lock:
                stub.script.policy_answers.append(policy_answer("p8", [revised(orders_policy(False), 8)], 8))
            pep.pull_now()
            assert pep.status().sync_token == "p5"
            assert pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_each_document_keeps_its_highest_revision():
    with local_stub() as stub:
        _hold(stub, "p10", True, 10)
        pep = Pep.create(_config(stub, "rev-document"))
        try:
            pep.pull_now()
            assert pep.decide(_alice(), _read()).is_permit()
            # A newer set whose copy of "orders" is older than the one held:
            # the held copy is kept, the other document is taken.
            other = caller_policy(NAME)
            other["isRoot"] = False
            with stub.script.lock:
                stub.script.policy_answers.append(policy_answer(
                    "p11", [revised(orders_policy(False), 9), revised(other, 11)], 11))
            pep.pull_now()
            status = pep.status()
            assert status.policy_revision == 11
            assert status.sync_token == "p11"
            assert status.policy_count == 2
            assert pep.decide(_alice(), _read()).is_permit()
            # A newer copy of "orders" is taken.
            with stub.script.lock:
                stub.script.policy_answers.append(policy_answer(
                    "p12", [revised(orders_policy(False), 12), revised(other, 11)], 12))
            pep.pull_now()
            assert pep.status().policy_revision == 12
            assert not pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_a_server_without_revisions_is_followed_by_its_token_as_before():
    with local_stub() as stub:
        _hold(stub, "p1", True, None)
        configuration = _config(stub, "rev-none")
        pep = Pep.create(configuration)
        try:
            pep.start()
            assert stub.wait_until(5, lambda seen: seen.count("/xacml/pep/heartbeat") >= 1)
            assert pep.status().policy_revision is None
            assert pep.decide(_alice(), _read()).is_permit()
            beat = stub.seen("/xacml/pep/heartbeat")[-1].json()
            assert "policyRevision" in beat and beat["policyRevision"] is None
            _hold(stub, "p0", False, None)
            pep.pull_now()
            assert pep.status().sync_token == "p0"
            assert pep.status().policy_revision is None
            assert not pep.decide(_alice(), _read()).is_permit()
            pep.pull_now()
            assert stub.seen("/xacml/pep/policies")[-1].header("If-None-Match") == '"p0"'
        finally:
            pep.close()


def test_the_heartbeat_reports_the_held_revision():
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-beat"))
        try:
            pep.start()
            assert stub.wait_until(5, lambda seen: seen.count("/xacml/pep/heartbeat") >= 1)
            assert stub.seen("/xacml/pep/heartbeat")[-1].json()["policyRevision"] == 5
            with stub.script.lock:
                stub.script.policy_revision = 6
            pep.pull_now()
            assert stub.wait_until(5, lambda seen: seen.seen("/xacml/pep/heartbeat")[-1].json()["policyRevision"] == 6)
        finally:
            pep.close()


def test_a_503_with_retry_after_keeps_the_held_set_and_pulls_again_soon():
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        configuration = _config(stub, "rev-503")
        configuration.poll_interval_ms = 600_000
        pep = Pep.create(configuration)
        try:
            pep.pull_now()
            unavailable = Scripted(503, {"error": "temporarily_unavailable",
                                         "error_description": "the revision is being assigned"},
                                   [("Retry-After", "1")])
            with stub.script.lock:
                stub.script.policy_answers.append(unavailable)
            pep.pull_now()
            status = pep.status()
            assert status.sync_token == "p5"
            assert status.policy_revision == 5
            assert status.pull_failures == 0
            assert status.last_error == ""
            assert pep.decide(_alice(), _read()).is_permit()
            # Started, the worker asks again after Retry-After rather than
            # at the ten-minute poll.
            with stub.script.lock:
                stub.script.policy_answers.append(unavailable)
            _hold(stub, "p6", False, 6)
            pep.start()
            assert stub.wait_until(6, lambda seen: pep.status().policy_revision == 6)
            assert not pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_async_the_worker_refuses_an_older_set_after_an_event():
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        configuration = _config(stub, "rev-async")
        configuration.signals = True
        pep = Pep.create(configuration)

        async def scenario():
            await pep.start_async()
            try:
                assert (await pep.decide_async(_alice(), _read())).is_permit()
                before = stub.count("/xacml/pep/policies")
                with stub.script.lock:
                    stub.script.policy_answers.append(policy_answer("p4", [revised(orders_policy(False), 4)], 4))
                assert pep.on_policy_event({"pep": NAME})
                for _ in range(100):
                    if stub.count("/xacml/pep/policies") > before:
                        break
                    await asyncio.sleep(0.05)
                assert stub.count("/xacml/pep/policies") > before
                await asyncio.sleep(0.1)
                assert pep.status().policy_revision == 5
                assert (await pep.decide_async(_alice(), _read())).is_permit()
            finally:
                await pep.stop_async()

        asyncio.run(scenario())


# -- the service going back: a restore, a memory store restarting ---------------


def _warnings(caplog, text: str) -> list:
    return [record for record in caplog.records
            if record.name == "iya_pep" and record.levelno == logging.WARNING and text in record.getMessage()]


def test_a_restored_lower_revision_is_refused_then_adopted_after_k_agreeing_answers(caplog):
    """A database restored from a backup answers an older set under its own
    token at every poll. Local mode refuses it RESTORE_AGREEMENTS - 1 times,
    then takes it: the held set, token and revision become the server's."""
    assert RESTORE_AGREEMENTS == 3
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-restore"))
        try:
            pep.pull_now()
            assert pep.decide(_alice(), _read()).is_permit()
            _hold(stub, "p2", False, 2)
            with caplog.at_level(logging.WARNING, logger="iya_pep"):
                for _ in range(RESTORE_AGREEMENTS - 1):
                    pep.pull_now()
                    status = pep.status()
                    assert status.policy_revision == 5
                    assert status.sync_token == "p5"
                    assert status.pull_failures == 0
                    assert pep.decide(_alice(), _read()).is_permit()
                pep.pull_now()
            status = pep.status()
            assert status.policy_revision == 2
            assert status.sync_token == "p2"
            assert status.last_error == ""
            assert not pep.decide(_alice(), _read()).is_permit()
            assert len(_warnings(caplog, "older policy set")) == 1
            assert len(_warnings(caplog, "went back to policy revision 2")) == 1
            # From here the server's numbering is followed as usual.
            pep.pull_now()
            assert stub.seen("/xacml/pep/policies")[-1].header("If-None-Match") == '"p2"'
            _hold(stub, "p3", True, 3)
            pep.pull_now()
            assert pep.status().policy_revision == 3
            assert pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_the_first_pull_is_a_full_pull_and_installs_whatever_revision_the_server_holds():
    """A full pull (no sync token sent) is authoritative. This package's only
    full pull is the first, so a PEP started against a restored server holds
    the restored revision at once."""
    with local_stub() as stub:
        _hold(stub, "p2", False, 2)
        pep = Pep.create(_config(stub, "rev-full"))
        try:
            pep.pull_now()
            assert stub.seen("/xacml/pep/policies")[-1].header("If-None-Match") is None
            assert pep.status().policy_revision == 2
            assert pep.status().sync_token == "p2"
            assert not pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_a_single_stale_answer_between_newer_ones_is_still_refused():
    """The race guard holds: answers that go back but do not agree with each
    other, or that a newer answer interrupts, never reach the count."""
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-stale"))
        try:
            pep.pull_now()
            stale = [
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
                # A newer answer ends the run.
                policy_answer("p7", [revised(orders_policy(True), 7)], 7),
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
                # The same revision under another token is another run.
                policy_answer("p3b", [revised(orders_policy(False), 3)], 3),
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
                # So is another lower revision.
                policy_answer("p4", [revised(orders_policy(False), 4)], 4),
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
                policy_answer("p3", [revised(orders_policy(False), 3)], 3),
            ]
            with stub.script.lock:
                stub.script.policy_answers.extend(stale)
            for index in range(len(stale)):
                pep.pull_now()
                if index >= 2:
                    assert pep.status().policy_revision == 7, "answer " + str(index)
                    assert pep.status().sync_token == "p7", "answer " + str(index)
                assert pep.decide(_alice(), _read()).is_permit(), "answer " + str(index)
            # None of the stale answers took the PEP below what it holds.
            assert pep.status().policy_revision == 7
        finally:
            pep.close()


def test_a_304_with_a_lower_policy_revision_lowers_the_held_one_only_after_k(caplog):
    """A memory-store server restarted with the same policies: the token is
    the same, so every poll is a 304, now at a lower Policy-Revision."""
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-304-lower"))
        try:
            pep.pull_now()
            with stub.script.lock:
                stub.script.policy_revision = 2
            with caplog.at_level(logging.WARNING, logger="iya_pep"):
                for _ in range(RESTORE_AGREEMENTS - 1):
                    pep.pull_now()
                    assert pep.status().policy_revision == 5
                pep.pull_now()
            assert pep.status().policy_revision == 2
            assert pep.status().sync_token == "p5"
            assert pep.status().pulls_changed == 1
            assert pep.decide(_alice(), _read()).is_permit()
            assert len(_warnings(caplog, "304 at policy revision 2")) == 1
            assert len(_warnings(caplog, "went back to policy revision 2")) == 1
            # The documents' old numbers are forgotten with the old
            # numbering: the next change, at revision 3, is taken whole.
            _hold(stub, "p3", False, 3)
            pep.pull_now()
            assert pep.status().policy_revision == 3
            assert not pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


def test_a_304_at_the_held_revision_ends_a_run_of_lower_ones():
    with local_stub() as stub:
        _hold(stub, "p5", True, 5)
        pep = Pep.create(_config(stub, "rev-304-run"))
        try:
            pep.pull_now()
            lower = Scripted(304, None, [("ETag", '"p5"'), ("Policy-Revision", "2")])
            level = Scripted(304, None, [("ETag", '"p5"'), ("Policy-Revision", "5")])
            with stub.script.lock:
                stub.script.policy_answers.extend([lower, lower, level, lower, lower])
            for _ in range(5):
                pep.pull_now()
                assert pep.status().policy_revision == 5
        finally:
            pep.close()


def test_a_server_numbering_only_documents_is_followed_back_after_k_agreeing_answers():
    """Per-document revisions are checked without a top-level one: an older
    copy is kept, and the held token with it so the question is asked again,
    until RESTORE_AGREEMENTS answers agree that the server went back."""
    with local_stub() as stub:
        with stub.script.lock:
            stub.script.policy_answers.append(policy_answer("p5", [revised(orders_policy(True), 5)], None))
        pep = Pep.create(_config(stub, "rev-documents-back"))
        try:
            pep.pull_now()
            assert pep.status().policy_revision is None
            assert pep.decide(_alice(), _read()).is_permit()
            with stub.script.lock:
                for _ in range(RESTORE_AGREEMENTS):
                    stub.script.policy_answers.append(policy_answer("p2", [revised(orders_policy(False), 2)], None))
            for _ in range(RESTORE_AGREEMENTS - 1):
                pep.pull_now()
                assert pep.status().sync_token == "p5"
                assert pep.decide(_alice(), _read()).is_permit()
            assert stub.seen("/xacml/pep/policies")[-1].header("If-None-Match") == '"p5"'
            pep.pull_now()
            assert pep.status().sync_token == "p2"
            assert not pep.decide(_alice(), _read()).is_permit()
        finally:
            pep.close()


# -- concurrency ----------------------------------------------------------------


def test_concurrency_parallel_pulls_of_revisions_n_and_n_minus_1_always_end_on_n():
    """Two pulls start together on a barrier, and the server answers one
    with revision N and the other with N - 1, in a random order each round:
    the older answer often arrives second. The PEP ends on N every time."""
    rounds = 60
    shuffle = random.Random(2352)
    with local_stub() as stub:
        _hold(stub, "p1", True, 1)
        pep = Pep.create(_config(stub, "rev-race"))
        try:
            pep.pull_now()
            for index in range(rounds):
                newest = 2 * index + 3
                answers = [
                    policy_answer("p" + str(newest), [revised(orders_policy(index % 2 == 0), newest)], newest),
                    policy_answer("p" + str(newest - 1), [revised(orders_policy(index % 2 == 1), newest - 1)],
                                  newest - 1),
                ]
                shuffle.shuffle(answers)
                with stub.script.lock:
                    stub.script.policy_answers.extend(answers)
                barrier = threading.Barrier(2)
                errors = []

                def one():
                    barrier.wait()
                    try:
                        pep.pull_now()
                    except Exception as error:  # noqa: BLE001 - a test collects every failure
                        errors.append(repr(error))

                workers = [threading.Thread(target=one) for _ in range(2)]
                for worker in workers:
                    worker.start()
                for worker in workers:
                    worker.join(10)
                assert errors == []
                status = pep.status()
                assert status.policy_revision == newest, "round " + str(index)
                assert status.sync_token == "p" + str(newest), "round " + str(index)
                assert pep.decide(_alice(), _read()).is_permit() is (index % 2 == 0), "round " + str(index)
        finally:
            pep.close()


def test_concurrency_many_pulls_racing_with_decides_never_go_backwards():
    """Eight threads pull while eight decide; the server answers revisions
    out of order. The held revision only ever rises."""
    with local_stub() as stub:
        _hold(stub, "p1", True, 1)
        pep = Pep.create(_config(stub, "rev-many"))
        try:
            pep.pull_now()
            order = list(range(2, 66))
            random.Random(7).shuffle(order)
            with stub.script.lock:
                for revision in order:
                    stub.script.policy_answers.append(
                        policy_answer("p" + str(revision), [revised(orders_policy(revision % 2 == 0), revision)],
                                      revision))
            barrier = threading.Barrier(16)
            seen_revisions: list[list[int]] = [[] for _ in range(8)]
            errors = []

            def puller(index):
                barrier.wait()
                try:
                    for _ in range(8):
                        pep.pull_now()
                        seen_revisions[index].append(pep.status().policy_revision)
                except Exception as error:  # noqa: BLE001
                    errors.append(repr(error))

            def decider():
                barrier.wait()
                try:
                    for _ in range(50):
                        pep.decide(_alice(), _read())
                except Exception as error:  # noqa: BLE001
                    errors.append(repr(error))

            workers = [threading.Thread(target=puller, args=(i,)) for i in range(8)]
            workers += [threading.Thread(target=decider) for _ in range(8)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(20)
            assert errors == []
            for revisions in seen_revisions:
                assert revisions == sorted(revisions)
            assert pep.status().policy_revision == 65
            assert pep.decide(_alice(), _read()).is_permit() is False
        finally:
            pep.close()
