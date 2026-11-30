# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import asyncio
import time

from iya_pep.access import Access
from iya_pep.config import PepConfig
from iya_pep.decision import Kind
from iya_pep.mode import Mode
from iya_pep.pep import Pep
from iya_pep.subject import Subject
from support import APP, NAME, Scripted, Stub, key_file


def _config(stub: Stub, tag: str) -> PepConfig:
    configuration = PepConfig(NAME, Mode.CENTRAL, key_file(tag), stub.base, APP)
    configuration.heartbeat_interval_ms = 1000
    return configuration


def _alice() -> Subject:
    return Subject.user("alice", {"acr": "urn:example:mfa"})


def test_start_decide_and_stop_async_run_off_the_event_loop():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.evaluations.append(Scripted(200, {"decision": True}))
            stub.script.evaluations.append(Scripted(200, {"decision": False}))
            stub.script.evaluations.append(Scripted(500, {"error": "server_error"}))
        pep = Pep.create(_config(stub, "async"))

        async def scenario():
            loop_thread = []
            ticks = 0

            async def ticker():
                nonlocal ticks
                while True:
                    ticks += 1
                    await asyncio.sleep(0)

            beat = asyncio.create_task(ticker())
            try:
                await pep.start_async()
                assert pep.status().running
                assert pep.status().registered
                permit = await pep.decide_async(_alice(), Access.of("read", "order", "42"))
                deny = await pep.decide_async(_alice(), Access.of("read", "order", "42"))
                down = await pep.decide_async(_alice(), Access.of("read", "order", "42"))
                await pep.stop_async()
            finally:
                beat.cancel()
            assert ticks > 0, "the event loop was blocked"
            return permit, deny, down

        permit, deny, down = asyncio.run(scenario())
        assert permit.kind() is Kind.PERMIT
        assert deny.kind() is Kind.DENY
        assert down.kind() is Kind.UNAVAILABLE
        assert down.http_status() == 403
        assert pep.status().running is False
        assert stub.count("/xacml/pep/register") == 1


def test_decide_async_is_unavailable_when_the_executor_cannot_run_it(monkeypatch):
    with Stub() as stub:
        pep = Pep.create(_config(stub, "async-broken"))

        async def refuse(*_args, **_kwargs):
            raise RuntimeError("cannot schedule new futures after shutdown")

        monkeypatch.setattr(asyncio, "to_thread", refuse)
        decision = asyncio.run(pep.decide_async(_alice(), Access.of("read", "order", "42")))
        assert decision.kind() is Kind.UNAVAILABLE
        assert "did not complete" in decision.why()
        assert decision.http_status() == 403
        asyncio.run(pep.stop_async())
        pep.close()


def test_a_held_token_survives_a_wall_clock_step(monkeypatch):
    with Stub() as stub:
        pep = Pep.create(_config(stub, "clock"))
        try:
            assert pep.decide(_alice(), Access.of("read", "order", "42")).is_permit()
            assert stub.count("/oauth2/token") == 1
            real = time.time
            # A wall clock stepped a day ahead (or back) must not expire a
            # token renewed by its monotonic age, nor keep one past its life.
            monkeypatch.setattr(time, "time", lambda: real() + 86_400)
            assert pep.decide(_alice(), Access.of("read", "order", "42")).is_permit()
            monkeypatch.setattr(time, "time", lambda: real() - 86_400)
            assert pep.decide(_alice(), Access.of("read", "order", "42")).is_permit()
            assert stub.count("/oauth2/token") == 1
        finally:
            monkeypatch.undo()
            pep.close()
