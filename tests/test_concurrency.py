# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The concurrency suite: the PEP shared by many request threads.

Threads start together on a barrier, the interpreter switches threads as
often as it can (sys.setswitchinterval), and each race runs for many rounds.
"""

import asyncio
import json
import sys
import threading
import time

import pytest

from iya_pep.access import Access
from iya_pep.config import PepConfig
from iya_pep.decision import Decision, Kind
from iya_pep.errors import PepException
from iya_pep.http import Answer
from iya_pep.mode import Mode
from iya_pep.pep import Pep
from iya_pep.permit_cache import PermitCache
from iya_pep.subject import Subject
from support import APP, NAME, key_file, local_stub


@pytest.fixture(autouse=True)
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def _race(fn, threads: int = 16):
    barrier = threading.Barrier(threads)
    out = [None] * threads
    errors = []

    def run(index):
        barrier.wait()
        try:
            out[index] = fn(index)
        except Exception as error:  # noqa: BLE001 - a test collects every failure
            errors.append(repr(error))

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
    assert not any(worker.is_alive() for worker in workers), "a raced thread did not finish"
    return out, errors


def _answer(status: int, value, etag: str = "") -> Answer:
    answer = Answer()
    answer.status = status
    answer.content_type = "application/json"
    answer.body = json.dumps(value)
    answer.etag = etag
    return answer


class _Fake:
    """A credential whose call() is a function of the test's choosing."""

    def __init__(self, handler) -> None:
        self.handler = handler

    def call(self, audience, method, url, accept, extra, body):
        return self.handler(method, url, extra, body)

    def thumbprint(self) -> str:
        return "t"

    def reload_key(self) -> bool:
        return False


def _central(tag: str, cache_ms: int = 60_000, max_entries: int | None = None) -> PepConfig:
    configuration = PepConfig(tag, Mode.CENTRAL, "k", "https://pdp.example/realm/r1", "app")
    configuration.permit_cache_ms = cache_ms
    if max_entries is not None:
        configuration.permit_cache_max_entries = max_entries
    return configuration


def _user(name: str, properties: dict | None = None) -> Subject:
    return Subject.user(name, {} if properties is None else properties)


# -- many subjects at once ----------------------------------------------------


def test_concurrency_parallel_central_decides_each_get_their_own_subjects_answer():
    def handler(method, url, extra, body):
        if url.endswith("/access/v1/evaluation"):
            who = body.json["subject"]["id"]
            return _answer(200, {"decision": who.endswith("0")})
        return _answer(404, {})

    pep = Pep(_central("parallel"), _Fake(handler))
    wrong = []
    for round_number in range(30):
        def one(index):
            name = "user" + str((index + round_number) % 20)
            decision = pep.decide(_user(name), Access.of("read", "order", "42"))
            if decision.is_permit() != name.endswith("0"):
                wrong.append((name, decision.kind()))
            return decision

        _, errors = _race(one)
        assert errors == []
    assert wrong == [], "a decision was another subject's"
    status = pep.status()
    assert status.decisions == 30 * 16
    assert status.allowed + status.refused + status.unavailable == status.decisions


def test_concurrency_parallel_local_decides_each_get_their_own_subjects_answer():
    with local_stub() as stub:
        configuration = PepConfig(NAME, Mode.LOCAL, key_file("concurrency-local"), stub.base, APP)
        configuration.decision_records = False
        pep = Pep.create(configuration)
        pep.pull_now()
        wrong = []
        for round_number in range(3):
            def one(index):
                mfa = (index + round_number) % 2 == 0
                subject = _user("u" + str(index), {"acr": "urn:example:mfa" if mfa else "urn:example:pwd"})
                decision = pep.decide(subject, Access.of("update", "order", "42"))
                if decision.is_permit() != mfa:
                    wrong.append((index, decision.kind(), decision.why()))
                return decision

            _, errors = _race(one, 8)
            assert errors == []
        assert wrong == []


def test_concurrency_decide_async_across_many_tasks_keeps_each_subjects_answer():
    def handler(method, url, extra, body):
        who = body.json["subject"]["id"]
        time.sleep(0.0005)
        return _answer(200, {"decision": who.endswith("0")})

    pep = Pep(_central("async-many"), _Fake(handler))

    async def main():
        async def one(index):
            name = "user" + str(index % 20)
            decision = await pep.decide_async(_user(name), Access.of("read", "order", "42"))
            return decision.is_permit() == name.endswith("0")

        return await asyncio.gather(*[one(i) for i in range(400)])

    results = asyncio.run(main())
    assert all(results)
    status = pep.status()
    assert status.decisions == 400
    assert status.allowed + status.refused + status.unavailable == 400


# -- no Permit outlives a policy change or an outage ---------------------------


def test_concurrency_a_permit_in_flight_across_a_policy_event_is_not_cached():
    asked = threading.Event()
    release = threading.Event()
    state = {"permit": True}

    def handler(method, url, extra, body):
        decided = state["permit"]
        asked.set()
        release.wait(5)
        return _answer(200, {"decision": decided})

    pep = Pep(_central("stale-event"), _Fake(handler))
    subject, access = _user("alice"), Access.of("read", "order", "42")
    in_flight = threading.Thread(target=lambda: pep.decide(subject, access))
    in_flight.start()
    assert asked.wait(5)
    state["permit"] = False
    assert pep.on_policy_event({}) is True
    release.set()
    in_flight.join(5)
    assert pep.status().permit_cache_entries == 0
    after = pep.decide(subject, access)
    assert after.kind() is Kind.DENY, "a Permit from before the policy change was served after it"


def test_concurrency_a_permit_in_flight_across_an_outage_is_not_cached():
    asked = threading.Event()
    release = threading.Event()

    def handler(method, url, extra, body):
        if body.json["subject"]["id"] == "down":
            raise PepException("transport", "the service is down")
        asked.set()
        release.wait(5)
        return _answer(200, {"decision": True})

    pep = Pep(_central("stale-outage"), _Fake(handler))
    access = Access.of("read", "order", "42")
    in_flight = threading.Thread(target=lambda: pep.decide(_user("alice"), access))
    in_flight.start()
    assert asked.wait(5)
    assert pep.decide(_user("down"), access).kind() is Kind.UNAVAILABLE
    release.set()
    in_flight.join(5)
    assert pep.status().permit_cache_entries == 0


def test_concurrency_policy_events_racing_central_decides_leave_no_stale_permit():
    state = {"permit": True}
    lock = threading.Lock()

    def handler(method, url, extra, body):
        with lock:
            decided = state["permit"]
        time.sleep(0.0002)
        return _answer(200, {"decision": decided})

    for round_number in range(20):
        with lock:
            state["permit"] = True
        pep = Pep(_central("stale-race-" + str(round_number)), _Fake(handler))
        access = Access.of("read", "order", "42")

        def one(index):
            if index == 0:
                time.sleep(0.0001)
                with lock:
                    state["permit"] = False
                pep.on_policy_event({})
                return None
            return pep.decide(_user("u" + str(index % 4)), access)

        _, errors = _race(one, 12)
        assert errors == []
        for index in range(4):
            assert pep.decide(_user("u" + str(index)), access).kind() is Kind.DENY


# -- pulls ---------------------------------------------------------------------


def test_concurrency_concurrent_pulls_never_install_an_older_catalogue():
    calls = {"n": 0}
    lock = threading.Lock()
    second_done = threading.Event()

    def handler(method, url, extra, body):
        with lock:
            calls["n"] += 1
            number = calls["n"]
        if number == 1:
            # The first pull is slow: it answers c1, after the second pull
            # has had every chance to answer c2.
            second_done.wait(0.5)
        answer = _answer(200, {"syncToken": "c" + str(number), "rows": [
            {"object": "subject", "property": "p" + str(number), "attributeId": "urn:x:" + str(number)}
        ]})
        if number == 2:
            second_done.set()
        return answer

    pep = Pep(_central("pulls", 0), _Fake(handler))
    first = threading.Thread(target=pep.pull_now)
    first.start()
    time.sleep(0.05)
    pep.pull_now()
    first.join(5)
    assert pep.status().catalogue_token == "c2", "an older pull was installed over a newer one"


def test_concurrency_many_pulls_at_once_end_on_the_newest_policy():
    with local_stub() as stub:
        configuration = PepConfig(NAME, Mode.LOCAL, key_file("concurrency-pulls"), stub.base, APP)
        pep = Pep.create(configuration)
        for round_number in range(5):
            token = "p" + str(round_number + 2)

            def one(index):
                if index == 0:
                    with stub.script.lock:
                        stub.script.policy_token = token
                pep.pull_now()

            _, errors = _race(one, 8)
            assert errors == []
            pep.pull_now()
            assert pep.status().sync_token == token


# -- start and stop ------------------------------------------------------------


def _pep_threads(name: str) -> list[threading.Thread]:
    return [thread for thread in threading.enumerate() if thread.name == "iya-pep " + name and thread.is_alive()]


def test_concurrency_start_and_stop_racing_never_hang_or_leave_a_worker():
    def handler(method, url, extra, body):
        time.sleep(0.001)
        raise PepException("transport", "down")

    for trial in range(60):
        name = "life-" + str(trial)
        pep = Pep(_central(name, 0), _Fake(handler))
        pep.start()
        barrier = threading.Barrier(2)
        stopper = threading.Thread(target=lambda: (barrier.wait(), pep.stop()), daemon=True)
        starter = threading.Thread(target=lambda: (barrier.wait(), pep.start()), daemon=True)
        stopper.start()
        starter.start()
        starter.join(5)
        stopper.join(5)
        assert not stopper.is_alive(), "stop() hung while start() raced it"
        assert not starter.is_alive(), "start() hung while stop() raced it"
        running = pep.status().running
        workers = _pep_threads(name)
        if running:
            assert any(thread is pep._worker for thread in workers), "running with no live worker"
        final = threading.Thread(target=pep.stop, daemon=True)
        final.start()
        final.join(5)
        assert not final.is_alive(), "the final stop() hung"
        until = time.monotonic() + 3
        while _pep_threads(name) and time.monotonic() < until:
            time.sleep(0.01)
        assert _pep_threads(name) == [], "a worker outlived the final stop()"
        assert pep.status().running is False


def test_concurrency_many_threads_starting_and_stopping_end_with_one_or_no_worker():
    def handler(method, url, extra, body):
        raise PepException("transport", "down")

    pep = Pep(_central("life-many", 0), _Fake(handler))
    for round_number in range(10):
        _, errors = _race(lambda index: pep.start() if index % 2 else pep.stop(), 8)
        assert errors == []
        pep.start()
        assert len(_pep_threads("life-many")) >= 1
        assert pep.status().running
    pep.stop()
    until = time.monotonic() + 3
    while _pep_threads("life-many") and time.monotonic() < until:
        time.sleep(0.01)
    assert _pep_threads("life-many") == []


# -- the bounded LRU Permit cache ------------------------------------------------


def test_concurrency_the_permit_cache_cap_holds_under_concurrent_inserts():
    cache = PermitCache(50, 60_000)
    permit = Decision.permit([], [])
    for round_number in range(10):
        generation = cache.generation()

        def one(index):
            for item in range(40):
                cache.put("k" + str(index) + "-" + str(item), generation, permit, time.monotonic_ns())
                assert len(cache) <= 50
                cache.get("k" + str(index) + "-" + str(item // 2), time.monotonic_ns())

        _, errors = _race(one)
        assert errors == []
        assert len(cache) == 50


def test_concurrency_the_peps_permit_cache_holds_its_cap_with_many_subjects():
    def handler(method, url, extra, body):
        return _answer(200, {"decision": True})

    pep = Pep(_central("cap", 60_000, 25), _Fake(handler))

    def one(index):
        for item in range(30):
            pep.decide(_user("u" + str(index) + "-" + str(item)), Access.of("read", "order", "1"))

    _, errors = _race(one)
    assert errors == []
    assert pep.status().permit_cache_entries == 25


def test_the_permit_cache_evicts_the_least_recently_used():
    cache = PermitCache(3, 60_000)
    permit = Decision.permit([], [])
    generation = cache.generation()
    for key, at in (("a", 1), ("b", 2), ("c", 3)):
        cache.put(key, generation, permit, at)
    assert cache.get("a", 4) is not None  # a is now the most recently used
    cache.put("d", generation, permit, 5)  # evicts b, the least recently used
    assert len(cache) == 3
    assert cache.get("b", 6) is None
    cache.put("e", generation, permit, 7)  # evicts c
    assert cache.get("c", 8) is None
    for key in ("a", "d", "e"):
        assert cache.get(key, 9) is not None


def test_the_permit_cache_drops_expired_permits_on_read_and_in_a_sweep():
    cache = PermitCache(10, 1)  # one millisecond
    permit = Decision.permit([], [])
    generation = cache.generation()
    cache.put("a", generation, permit, 0)
    cache.put("b", generation, permit, 0)
    assert cache.get("a", 500_000) is not None
    assert cache.get("a", 1_000_000) is None
    assert len(cache) == 1
    cache.sweep(2_000_000)
    assert len(cache) == 0
    cache.put("c", generation, permit, 10_000_000)
    cache.put("d", generation, permit, 10_000_100)
    # an insert a lifetime after the last sweep sweeps again
    cache.put("e", generation, permit, 20_000_000)
    assert len(cache) == 1
    assert cache.get("e", 20_000_001) is not None


def test_the_permit_cache_refuses_a_put_from_before_a_clear():
    cache = PermitCache(10, 60_000)
    permit = Decision.permit([], [])
    generation = cache.generation()
    cache.clear()
    assert cache.put("a", generation, permit, 1) is False
    assert len(cache) == 0
    assert cache.put("a", cache.generation(), permit, 1) is True


def test_permit_cache_max_entries_is_validated():
    def read(extra):
        section = {"name": "pep-1", "assertionKey": "/k.pem", "mode": "central"}
        section.update(extra)
        return PepConfig.from_json(section, "https://sts.example", "app")

    assert read({}).permit_cache_max_entries == 10_000
    assert read({"permitCacheMaxEntries": 1}).permit_cache_max_entries == 1
    assert read({"permitCacheMaxEntries": 1_000_000}).permit_cache_max_entries == 1_000_000
    for bad in (0, 1_000_001, -1, 10.0, "10", True):
        with pytest.raises(PepException) as caught:
            read({"permitCacheMaxEntries": bad})
        assert "permitCacheMaxEntries" in caught.value.detail()
    configuration = _central("validate")
    configuration.permit_cache_max_entries = 0
    with pytest.raises(PepException):
        configuration.validate()
