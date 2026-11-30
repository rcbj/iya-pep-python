# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import time
from pathlib import Path

import pytest

from iya_pep.access import Access
from iya_pep.config import PepConfig
from iya_pep.decision import Decision, Kind
from iya_pep.errors import PepException
from iya_pep.mode import Mode
from iya_pep.pep import PROTOCOL_VERSION, Pep
from iya_pep.signing import jwk_thumbprint
from iya_pep.subject import Subject
from support import APP, NAME, Scripted, Stub, claims, ec_pem, key_file


def test_the_grant_is_a_dpop_bound_self_assertion_per_audience_with_one_nonce_retry():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.token_nonce_first = True
        pep = Pep.create(_config(stub, "grant"))
        try:
            assert pep.decide(_alice(), _read42()).is_permit()
            grants = stub.seen("/oauth2/token")
            assert len(grants) == 2
            assert grants[0].proof().get("nonce") is None
            assert grants[1].proof()["nonce"] == "n-token"
            grant = grants[1]
            assert grant.form("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer"
            assert grant.form("client_id") == "sts-remote-pep"
            assert grant.form("scope") == "authzen:evaluate"
            assert grant.form("resource") == stub.base + "/access/v1"
            assertion = claims(grant.form("assertion"))
            assert assertion["iss"] == NAME
            assert assertion["sub"] == NAME
            assert assertion["aud"] == stub.base + "/oauth2/token"
            assert assertion["exp"] > assertion["iat"]
            assert pep.key_thumbprint() == jwk_thumbprint(grants[1].proof_header()["jwk"])
            evaluation = stub.seen("/access/v1/evaluation")[0]
            assert evaluation.header("Authorization") == "DPoP tok-authzen:evaluate-1"
            proof = evaluation.proof()
            assert proof["htm"] == "POST"
            assert proof["htu"] == stub.base + "/access/v1/evaluation"
            assert isinstance(proof["ath"], str)
        finally:
            pep.close()


def test_the_evaluation_carries_the_bound_application_and_the_subjects_claims():
    with Stub() as stub:
        configuration = _config(stub, "body")
        configuration.supported_obligations = ["step-up"]
        with stub.script.lock:
            stub.script.catalogue_rows.append({"object": "subject", "property": "acr", "attributeId": "urn:example:acr"})
        pep = Pep.create(configuration)
        try:
            pep.pull_now()
            access = _read42()
            access.context["application"] = "another-app"
            subject = _alice()
            subject.properties["email"] = "alice@example.com"
            pep.decide(subject, access)
            body = stub.seen("/access/v1/evaluation")[0].json()
            assert body["subject"] == {"type": "user", "id": "alice", "properties": {"acr": "urn:example:mfa"}}
            authorization = stub.seen("/xacml/pep/authzen-catalogue")[0].header("Authorization")
            assert authorization is not None and authorization.startswith("DPoP ")
            pep.pull_now()
            assert stub.seen("/xacml/pep/authzen-catalogue")[1].header("If-None-Match") == '"c1"'
            assert body["action"] == {"name": "read"}
            assert body["resource"] == {"type": "order", "id": "42"}
            assert body["context"]["application"] == APP
            assert body["context"]["supported_obligations"] == ["step-up"]
        finally:
            pep.close()


def test_permit_deny_obligations_and_failing_closed():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.evaluations.append(Scripted(200, {
                "decision": True,
                "context": {"obligations": [{"id": "o1", "type": "step-up", "properties": {"acr_value": "phr"}}]},
            }))
            stub.script.evaluations.append(Scripted(200, {"decision": False, "context": {"reason_admin": {"en": "not the owner"}}}))
            stub.script.evaluations.append(Scripted(500, {"error": "server_error"}))
            stub.script.evaluations.append(Scripted(400, {"error": "invalid_request", "error_description": "no resource.type"}))
        pep = Pep.create(_config(stub, "answers"))
        try:
            permit = pep.decide(_alice(), _read42())
            assert permit.kind() is Kind.PERMIT
            assert len(permit.obligations()) == 1
            assert permit.obligations()[0].kind == "step-up"
            assert permit.obligations()[0].properties["acr_value"] == "phr"
            assert permit.advice() == []
            assert pep.decide(_alice(), _read42()) == Decision.deny("not the owner")
            assert pep.decide(_alice(), _read42()).kind() is Kind.UNAVAILABLE
            refused = pep.decide(_alice(), _read42())
            assert refused.kind() is Kind.DENY
            assert "no resource.type" in refused.why()
        finally:
            pep.close()
        gone = _config(stub, "gone")
        gone.pdp_url = "http://127.0.0.1:9/realm/r1"
        gone.timeout_ms = 500
        missing = Pep.create(gone)
        try:
            assert missing.decide(_alice(), _read42()).kind() is Kind.UNAVAILABLE
            status = missing.status()
            assert status.decisions == 1
            assert status.unavailable == 1
        finally:
            missing.close()


def test_a_refused_token_is_replaced_once_and_only_once():
    invalid = [("WWW-Authenticate", 'DPoP error="invalid_token"')]
    with Stub() as stub:
        with stub.script.lock:
            stub.script.evaluations.append(Scripted(401, {"error": "invalid_token"}, invalid))
        pep = Pep.create(_config(stub, "replace"))
        try:
            assert pep.decide(_alice(), _read42()).is_permit()
            calls = stub.seen("/access/v1/evaluation")
            assert len(calls) == 2
            assert calls[0].header("Authorization") != calls[1].header("Authorization")
            assert stub.count("/oauth2/token") == 2
            with stub.script.lock:
                stub.script.evaluations.append(Scripted(401, {"error": "invalid_token"}, invalid))
                stub.script.evaluations.append(Scripted(401, {"error": "invalid_token"}, invalid))
            assert pep.decide(_alice(), _read42()).kind() is Kind.UNAVAILABLE
            assert stub.count("/access/v1/evaluation") == 4
        finally:
            pep.close()


def test_a_resource_nonce_demand_is_answered_once():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.evaluations.append(Scripted(401, {"error": "use_dpop_nonce"}, [
                ("WWW-Authenticate", 'DPoP error="use_dpop_nonce"'),
                ("DPoP-Nonce", "n-res"),
            ]))
        pep = Pep.create(_config(stub, "rnonce"))
        try:
            assert pep.decide(_alice(), _read42()).is_permit()
            calls = stub.seen("/access/v1/evaluation")
            assert len(calls) == 2
            assert calls[1].proof()["nonce"] == "n-res"
            assert calls[0].header("Authorization") == calls[1].header("Authorization")
        finally:
            pep.close()


def test_a_refused_grant_is_unavailable_and_not_asked_again_at_once():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.token_refused = True
        pep = Pep.create(_config(stub, "refused"))
        try:
            first = pep.decide(_alice(), _read42())
            assert first.kind() is Kind.UNAVAILABLE
            assert "invalid_grant" in first.why()
            assert pep.decide(_alice(), _read42()).kind() is Kind.UNAVAILABLE
            assert stub.count("/oauth2/token") == 1
            assert stub.count("/access/v1/evaluation") == 0
        finally:
            pep.close()


def test_the_permit_cache_is_short_and_cleared_by_the_event():
    with Stub() as stub:
        configuration = _config(stub, "cache")
        configuration.permit_cache_ms = 30_000
        pep = Pep.create(configuration)
        try:
            assert pep.decide(_alice(), _read42()).is_permit()
            assert pep.decide(_alice(), _read42()).is_permit()
            assert stub.count("/access/v1/evaluation") == 1
            assert pep.status().permit_cache_hits == 1
            assert pep.status().permit_cache_entries == 1
            assert pep.decide(_alice(), Access.of("write", "order", "42")).is_permit()
            assert stub.count("/access/v1/evaluation") == 2
            assert pep.on_policy_event({"pep": "someone-else", "changed": ["policies"]}) is False
            pep.decide(_alice(), _read42())
            assert stub.count("/access/v1/evaluation") == 2
            assert pep.on_policy_event({"pep": NAME, "changed": ["policies"], "sync_token": "t2"}) is True
            pep.decide(_alice(), _read42())
            assert stub.count("/access/v1/evaluation") == 3
            with stub.script.lock:
                stub.script.evaluation_status = 200
                stub.script.evaluation_body = {"decision": False}
            pep.on_policy_event({"pep": NAME})
            assert pep.decide(_alice(), _read42()).is_permit() is False
            assert pep.decide(_alice(), _read42()).is_permit() is False
            assert stub.count("/access/v1/evaluation") == 5
        finally:
            pep.close()


def test_start_registers_as_embedded_and_the_heartbeat_reports():
    with Stub() as stub:
        pep = Pep.create(_config(stub, "register"))
        try:
            pep.start()
            register = stub.seen("/xacml/pep/register")
            assert len(register) == 1
            body = register[0].json()
            assert body["kind"] == "embedded"
            assert body["application"] == APP
            assert body["mode"] == "central"
            assert body["protocolVersion"] == PROTOCOL_VERSION
            assert body["name"] == NAME
            assert stub.seen("/oauth2/token")[0].form("scope") == "xacml:pep"
            assert pep.status().registered is True
            assert stub.wait_until(5, lambda seen: seen.count("/xacml/pep/heartbeat") >= 1)
            beat = stub.seen("/xacml/pep/heartbeat")[0].json()
            assert beat["kind"] == "embedded"
            assert beat["policyEvents"] == "none"
            assert isinstance(beat["decisions"], int)
            with stub.script.lock:
                stub.script.heartbeat_status = 404
            assert stub.wait_until(6, lambda seen: seen.count("/xacml/pep/register") >= 2)
        finally:
            pep.close()
        assert pep.status().running is False


def test_a_registration_the_service_refuses_is_retried_and_on_the_status():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.register_status = 403
        pep = Pep.create(_config(stub, "regfail"))
        try:
            pep.start()
            assert pep.status().registered is False
            assert "403" in pep.status().last_error
            time.sleep(3.5)
            tries = stub.count("/xacml/pep/register")
            assert 2 <= tries <= 3, "tries " + str(tries)
            with stub.script.lock:
                stub.script.register_status = 201
            assert stub.wait_until(6, lambda seen: pep.status().registered)
        finally:
            pep.close()


def test_a_changed_key_file_drops_the_tokens_and_a_bad_one_is_refused_at_start():
    with Stub() as stub:
        configuration = _config(stub, "rekey")
        pep = Pep.create(configuration)
        try:
            before = pep.key_thumbprint()
            pep.decide(_alice(), _read42())
            time.sleep(0.02)
            Path(configuration.assertion_key).write_text(ec_pem(3), encoding="utf-8")
            assert pep.reload_key() is True
            assert pep.key_thumbprint() != before
            pep.decide(_alice(), _read42())
            grants = stub.seen("/oauth2/token")
            assert len(grants) == 2
            assert pep.key_thumbprint() == jwk_thumbprint(grants[1].proof_header()["jwk"])
            assert pep.reload_key() is False
        finally:
            pep.close()
        bad = Path(key_file("bad-unused", "not a key"))
        refused = _config(stub, "bad-unused-config")
        refused.assertion_key = str(bad)
        with pytest.raises(PepException) as caught:
            Pep.create(refused)
        assert caught.value.code() == "config"


def test_a_configuration_from_json_runs():
    with Stub() as stub:
        section = {"name": NAME, "assertionKey": key_file("json"), "mode": "central", "permitCacheMs": 1000}
        pep = Pep.create(PepConfig.from_json(section, stub.base, APP))
        try:
            assert pep.decide(_alice(), _read42()).is_permit()
        finally:
            pep.close()


def test_advice_in_the_answers_context_is_handed_as_local_hands_it():
    with Stub() as stub:
        with stub.script.lock:
            stub.script.evaluations.append(Scripted(200, {
                "decision": True,
                "context": {
                    "xacml_decision": "Permit",
                    "advice": [{
                        "id": "urn:example:advice:banner",
                        "attributes": [
                            {"id": "urn:example:text", "value": "be careful"},
                            {"id": "urn:example:tag", "value": "a"},
                            {"id": "urn:example:tag", "value": "b"},
                            {"id": "urn:example:count", "value": 3},
                        ],
                    }],
                },
            }))
        pep = Pep.create(_config(stub, "advice"))
        try:
            permit = pep.decide(_alice(), _read42())
            assert permit.kind() is Kind.PERMIT
            assert permit.obligations() == []
            assert len(permit.advice()) == 1
            advice = permit.advice()[0]
            assert advice.id == "urn:example:advice:banner"
            assert advice.kind == "urn:example:advice:banner"
            assert advice.properties["urn:example:text"] == "be careful"
            assert advice.properties["urn:example:tag"] == ["a", "b"]
            assert advice.properties["urn:example:count"] == "3"
        finally:
            pep.close()


def test_local_is_the_default_mode():
    with Stub() as stub:
        section = {"name": NAME, "assertionKey": key_file("json-default")}
        read = PepConfig.from_json(section, stub.base, APP)
        assert read.mode is Mode.LOCAL
        Pep.create(read).close()


def test_a_failing_service_drops_the_cached_permits():
    with Stub() as stub:
        configuration = _config(stub, "cache-outage")
        configuration.permit_cache_ms = 30_000
        pep = Pep.create(configuration)
        try:
            assert pep.decide(_alice(), _read42()).is_permit()
            assert pep.decide(_alice(), _read42()).is_permit()
            assert stub.count("/access/v1/evaluation") == 1
            with stub.script.lock:
                stub.script.evaluation_status = 503
                stub.script.evaluation_body = {}
            down = pep.decide(_alice(), Access.of("write", "order", "42"))
            assert down.kind() is Kind.UNAVAILABLE
            assert down.http_status() == 403
            assert pep.status().permit_cache_entries == 0
            again = pep.decide(_alice(), _read42())
            assert again.kind() is Kind.UNAVAILABLE
            assert stub.count("/access/v1/evaluation") == 3
            with stub.script.lock:
                stub.script.evaluation_status = 200
                stub.script.evaluation_body = {"decision": True}
            assert pep.decide(_alice(), _read42()).is_permit()
            assert pep.decide(_alice(), _read42()).is_permit()
            assert stub.count("/access/v1/evaluation") == 4
            with stub.script.lock:
                stub.script.heartbeat_status = 503
            pep.start()
            before = pep.status().heartbeat_failures
            assert stub.wait_until(10, lambda seen: pep.status().heartbeat_failures > before)
            assert pep.status().permit_cache_entries == 0
            assert pep.decide(_alice(), _read42()).is_permit()
            assert stub.count("/access/v1/evaluation") == 5
        finally:
            pep.close()


def _config(stub: Stub, tag: str) -> PepConfig:
    configuration = PepConfig(NAME, Mode.CENTRAL, key_file(tag), stub.base, APP)
    configuration.heartbeat_interval_ms = 1000
    return configuration


def _alice() -> Subject:
    return Subject.user("alice", {"acr": "urn:example:mfa"})


def _read42() -> Access:
    return Access.of("read", "order", "42")
