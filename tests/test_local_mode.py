# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import time

import pytest

from iya_pep.access import Access
from iya_pep.config import PepConfig
from iya_pep.decision import Kind
from iya_pep.engine.model import Names
from iya_pep.errors import PepException
from iya_pep.events import EventStream
from iya_pep.mode import Mode
from iya_pep.pep import Pep
from iya_pep.subject import Subject
from support import APP, IDENTITY, NAME, caller_policy, key_file, local_stub, orders_policy


def test_nothing_is_permitted_before_the_first_pull():
    with local_stub() as stub:
        pep = Pep.create(_config(stub, "l-before"))
        try:
            decision = pep.decide(_alice(None), _on("read"))
            assert decision.kind() is Kind.UNAVAILABLE
            assert "no policy" in decision.why()
            assert stub.count("/access/v1/evaluation") == 0
        finally:
            pep.close()


def test_a_permit_and_a_deny_are_decided_in_process_and_recorded():
    with local_stub() as stub:
        pep = Pep.create(_config(stub, "l-decide"))
        try:
            pep.start()
            pull = stub.seen("/xacml/pep/policies")[0]
            assert "scope=bound-application" in pull.query
            assert "pep=" + NAME in pull.query
            assert sum(1 for grant in stub.seen("/oauth2/token") if grant.form("scope") == "xacml:pep") == 1
            assert pep.decide(_alice(None), _on("read")).is_permit()
            assert pep.decide(_alice(None), _on("write")).kind() is Kind.DENY
            assert stub.count("/access/v1/evaluation") == 0
            status = pep.status()
            assert status.holds_policy is True
            assert status.policy_count == 1
            assert status.sync_token == "p1"
        finally:
            pep.close()
        pushes = stub.seen("/admin-api/pep-audit")
        assert len(pushes) == 1
        events = pushes[0].json()["events"]
        assert len(events) == 2
        assert events[0]["seq"] == 1
        assert events[0]["kind"] == "authzen"
        assert events[0]["allowed"] is True
        assert events[1]["allowed"] is False
        assert events[0]["application"] == APP
        assert pushes[0].form("scope") is None
        assert any(grant.form("scope") == "xacml:pep-audit" for grant in stub.seen("/oauth2/token"))
        assert pep.status().records_queued == 0


def test_a_claim_reaches_the_policy_through_the_catalogue():
    with local_stub() as stub:
        pep = Pep.create(_config(stub, "l-claim"))
        try:
            pep.pull_now()
            assert pep.decide(_alice("urn:example:mfa"), _on("update")).is_permit()
            assert pep.decide(_alice("urn:example:pwd"), _on("update")).is_permit() is False
            assert pep.decide(_alice(None), _on("update")).is_permit() is False
        finally:
            pep.close()


def test_the_pip_is_asked_once_for_what_the_request_does_not_carry():
    with local_stub() as stub:
        with stub.script.lock:
            stub.script.pip_answer = (
                '<PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="'
                + "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
                + '"><Attribute AttributeId="urn:example:dept" IncludeInResult="false"><AttributeValue DataType="'
                + Names.STRING + '">eng</AttributeValue></Attribute></Attributes></PIPResponse>'
            )
        pep = Pep.create(_config(stub, "l-pip"))
        try:
            pep.pull_now()
            assert pep.decide(_alice("urn:example:mfa"), _on("delete")).is_permit()
            queries = stub.seen("/xacml/pip")
            assert len(queries) == 1
            assert ">alice<" in queries[0].body
            assert "urn:example:dept" in queries[0].body
            assert 'AttributeId="urn:example:acr" DataType' not in queries[0].body
            with stub.script.lock:
                stub.script.pip_answer = ""
            assert pep.decide(_alice(None), _on("delete")).is_permit() is False
        finally:
            pep.close()


def test_a_second_pull_sends_the_tokens_and_keeps_the_set_on_304():
    with local_stub() as stub:
        pep = Pep.create(_config(stub, "l-304"))
        try:
            pep.pull_now()
            pep.pull_now()
            pulls = stub.seen("/xacml/pep/policies")
            assert len(pulls) == 2
            assert pulls[0].header("If-None-Match") is None
            assert pulls[1].header("If-None-Match") == '"p1"'
            assert stub.seen("/xacml/pep/authzen-catalogue")[1].header("If-None-Match") == '"c1"'
            assert pep.decide(_alice(None), _on("read")).is_permit()
        finally:
            pep.close()


def test_the_event_makes_the_pep_pull_with_its_own_token():
    with local_stub() as stub:
        configuration = _config(stub, "l-event")
        configuration.signals = True
        pep = Pep.create(configuration)
        try:
            pep.set_event_stream(EventStream.REQUESTED)
            pep.start()
            assert pep.decide(_alice(None), _on("read")).is_permit()
            with stub.script.lock:
                stub.script.policies.clear()
                stub.script.policies.append(orders_policy(False))
                stub.script.policy_token = "p2"
            before = stub.count("/xacml/pep/policies")
            assert pep.on_policy_event({"pep": "another-pep", "changed": ["policies"], "sync_token": "p2"}) is False
            time.sleep(1.5)
            assert stub.count("/xacml/pep/policies") == before
            assert pep.on_policy_event({"pep": NAME, "changed": ["policies"], "sync_token": "forged-token"}) is True
            assert stub.wait_until(5, lambda seen: not pep.decide(_alice(None), _on("read")).is_permit())
            assert pep.status().sync_token == "p2"
            pull = stub.seen("/xacml/pep/policies")[-1]
            assert pull.header("Authorization").startswith("DPoP tok-xacml:pep-")
        finally:
            pep.close()


def test_without_a_signal_stream_the_pep_polls():
    with local_stub() as stub:
        configuration = _config(stub, "l-poll")
        configuration.poll_interval_ms = 1000
        pep = Pep.create(configuration)
        try:
            pep.start()
            assert pep.decide(_alice(None), _on("read")).is_permit()
            with stub.script.lock:
                stub.script.policies.clear()
                stub.script.policies.append(orders_policy(False))
                stub.script.policy_token = "p2"
            assert stub.wait_until(5, lambda seen: not pep.decide(_alice(None), _on("read")).is_permit())
        finally:
            pep.close()


def test_with_a_stream_it_waits_for_the_event_or_a_heartbeat_saying_it_is_stale():
    with local_stub() as stub:
        configuration = _config(stub, "l-stale")
        configuration.signals = True
        configuration.poll_interval_ms = 1000
        pep = Pep.create(configuration)
        try:
            pep.set_event_stream(EventStream.REQUESTED)
            pep.start()
            with stub.script.lock:
                stub.script.policies.clear()
                stub.script.policies.append(orders_policy(False))
                stub.script.policy_token = "p2"
            time.sleep(2.5)
            assert pep.decide(_alice(None), _on("read")).is_permit()
            with stub.script.lock:
                stub.script.heartbeat_current = False
            assert stub.wait_until(5, lambda seen: not pep.decide(_alice(None), _on("read")).is_permit())
        finally:
            pep.close()


def test_a_set_that_does_not_compile_keeps_the_one_held():
    with local_stub() as stub:
        pep = Pep.create(_config(stub, "l-broken"))
        try:
            pep.pull_now()
            with stub.script.lock:
                broken = orders_policy(False)
                broken["document"] = "<Policy this is not xml"
                stub.script.policies.clear()
                stub.script.policies.append(broken)
                stub.script.policy_token = "p3"
            with pytest.raises(PepException) as caught:
                pep.pull_now()
            assert caught.value.code() == "policy"
            assert pep.decide(_alice(None), _on("read")).is_permit()
            assert pep.status().sync_token == "p1"
        finally:
            pep.close()


def test_the_heartbeat_reports_what_is_held_and_the_stream():
    with local_stub() as stub:
        configuration = _config(stub, "l-beat")
        configuration.signals = True
        pep = Pep.create(configuration)
        try:
            pep.set_event_stream(EventStream.REQUESTED)
            pep.start()
            assert stub.wait_until(5, lambda seen: seen.count("/xacml/pep/heartbeat") >= 1)
            beat = stub.seen("/xacml/pep/heartbeat")[0].json()
            assert beat["mode"] == "local"
            assert beat["syncToken"] == "p1"
            assert beat["policyCount"] == 1
            assert beat["policyEvents"] == "requested"
            pep.set_event_stream(EventStream.EXCLUDED)
            assert stub.wait_until(5, lambda seen: seen.seen("/xacml/pep/heartbeat")[-1].json()["policyEvents"] == "excluded")
        finally:
            pep.close()


def test_the_status_reports_times_counters_and_what_is_held():
    with local_stub() as stub:
        configuration = _config(stub, "l-status")
        configuration.signals = True
        configuration.fallback_poll_ms = 60_000
        pep = Pep.create(configuration)
        try:
            pep.set_event_stream(EventStream.REQUESTED)
            before = pep.status()
            assert before.uptime is None
            assert before.since_last_pull is None
            assert before.until_next_pull is None
            pep.start()
            assert stub.wait_until(5, lambda seen: pep.status().until_next_pull is not None and pep.status().since_last_heartbeat is not None)
            pep.decide(_alice(None), _on("read"))
            pep.decide(_alice(None), _on("write"))
            pep.on_policy_event({"pep": "another-pep"})
            pep.on_policy_event({"pep": NAME})
            assert stub.wait_until(5, lambda seen: pep.status().pulls >= 2)
            status = pep.status()
            assert status.uptime is not None
            assert status.policy_count == 1
            assert status.decisions == 2
            assert status.allowed == 1
            assert status.refused == 1
            assert status.pulls_changed == 1
            assert status.pull_failures == 0
            assert status.since_policy_update is not None
            assert status.since_last_pull is not None
            assert status.since_last_pull <= status.since_policy_update
            assert status.until_next_pull <= 60_000 and status.until_next_pull > 50_000
            assert status.until_next_heartbeat <= 1000
            assert status.heartbeats >= 1
            assert status.registrations == 1
            assert status.events_received == 1
            assert status.events_ignored == 1
            assert status.since_last_event is not None
            assert status.catalogue_token == "c1"
            assert status.catalogue_subject_properties == 1
            assert status.event_stream is EventStream.REQUESTED
            assert status.max_decision_micros >= status.mean_decision_micros > 0
            assert status.pdp_url == stub.base
        finally:
            pep.close()
        assert pep.status().until_next_pull is None


def test_the_caller_fact_is_the_dn_the_registration_named():
    with local_stub() as stub:
        with stub.script.lock:
            stub.script.policies.clear()
            stub.script.policies.append(caller_policy(IDENTITY))
        unregistered = Pep.create(_config(stub, "l-caller-name"))
        pep = Pep.create(_config(stub, "l-caller-dn"))
        try:
            unregistered.pull_now()
            assert unregistered.decide(_alice(None), _on("who")).is_permit() is False
            pep.start()
            assert pep.status().registered is True
            assert pep.decide(_alice(None), _on("who")).is_permit()
            with stub.script.lock:
                stub.script.policies.clear()
                stub.script.policies.append(caller_policy(NAME))
                stub.script.policy_token = "p-name"
            unregistered.pull_now()
            assert unregistered.decide(_alice(None), _on("who")).is_permit()
        finally:
            pep.close()
            unregistered.close()


def test_a_stream_that_is_down_or_not_yet_reported_means_polling():
    with local_stub() as stub:
        configuration = _config(stub, "l-down")
        configuration.signals = True
        configuration.poll_interval_ms = 1000
        pep = Pep.create(configuration)
        try:
            assert pep.status().event_stream is EventStream.DOWN
            pep.start()
            assert pep.decide(_alice(None), _on("read")).is_permit()
            with stub.script.lock:
                stub.script.policies.clear()
                stub.script.policies.append(orders_policy(False))
                stub.script.policy_token = "p2"
            assert stub.wait_until(5, lambda seen: not pep.decide(_alice(None), _on("read")).is_permit())
            pep.set_event_stream(EventStream.REQUESTED)
            time.sleep(1.5)
            assert pep.status().until_next_pull > 10_000
            pep.set_event_stream(EventStream.DOWN)
            time.sleep(1.5)
            assert pep.status().until_next_pull <= 1000
            assert any(seen.json().get("policyEvents") == "down" for seen in stub.seen("/xacml/pep/heartbeat"))
        finally:
            pep.close()


def _config(stub, tag: str) -> PepConfig:
    configuration = PepConfig(NAME, Mode.LOCAL, key_file(tag), stub.base, APP)
    configuration.heartbeat_interval_ms = 1000
    return configuration


def _alice(acr: str | None) -> Subject:
    properties = {} if acr is None else {"acr": acr}
    return Subject.user("alice", properties)


def _on(action: str) -> Access:
    return Access.of(action, "order", "42")
