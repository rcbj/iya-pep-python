# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A stub PDP and P-256 keys for the PEP tests."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import gettempdir
from urllib.parse import unquote_plus

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from iya_pep.jsonutil import is_array, is_integral, is_object, loads
from iya_pep.signing import b64url_decode

REALM = "r1"
NAME = "pep-orders"
IDENTITY = "cn=pep-orders,ou=users,dc=example,dc=com"
APP = "orders"


def ec_pem(fill: int) -> str:
    scalar = int.from_bytes(bytes([fill & 0xFF]) * 32, "big")
    key = ec.derive_private_key(scalar, ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem.decode("ascii")


def key_file(tag: str, pem: str | None = None) -> str:
    path = Path(gettempdir()) / ("iya-pep-test-" + tag + "-" + str(os.getpid()) + ".pem")
    path.write_text(ec_pem(9) if pem is None else pem, encoding="utf-8")
    return str(path)


class Seen:
    def __init__(self, method: str, path: str, query: str, headers: list[tuple[str, str]], body: str) -> None:
        self.method = method
        self.path = path
        self.query = "" if query is None else query
        self.headers = headers
        self.body = "" if body is None else body

    def header(self, name: str) -> str | None:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None

    def json(self):
        parsed = loads(self.body)
        return parsed

    def form(self, key: str) -> str | None:
        if not self.body:
            return None
        for pair in self.body.split("&"):
            eq = pair.find("=")
            raw_key = pair if eq < 0 else pair[:eq]
            raw_value = "" if eq < 0 else pair[eq + 1 :]
            if unquote_plus(raw_key) == key:
                return unquote_plus(raw_value)
        return None

    def proof(self):
        header = self.header("DPoP")
        return claims("" if header is None else header)

    def proof_header(self):
        header = self.header("DPoP")
        return part("" if header is None else header, 0)


def claims(jws: str):
    return part(jws, 1)


def part(jws: str, index: int):
    pieces = jws.split(".")
    if index >= len(pieces) or not pieces[index]:
        return None
    try:
        return json.loads(b64url_decode(pieces[index]))
    except Exception:
        return None


class Scripted:
    def __init__(self, status: int, body, headers: list[tuple[str, str]] | None = None) -> None:
        self.status = status
        self.body = body
        self.headers = [] if headers is None else headers


class Script:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.token_nonce_first = False
        self.token_refused = False
        self.evaluations: deque[Scripted] = deque()
        self.evaluation_status = 200
        self.evaluation_body = {"decision": True}
        self.heartbeat_status = 200
        self.heartbeat_current = True
        self.policies: list = []
        self.policy_token = "p1"
        # The repository revision, as iya-sts #2352 sends it: None is a
        # server from before revisions, which sends none.
        self.policy_revision: int | None = None
        # Answers to the policy pull taken before the script's own, one per
        # pull: a lagging node, a 503 while a revision is being assigned.
        self.policy_answers: deque[Scripted] = deque()
        self.catalogue_rows: list = []
        self.catalogue_token = "c1"
        self.obligations_profile = False
        self.pip_answer = ""
        self.register_status = 201

    def answer(self, request: Seen, tokens: list[int], nonce_asked: list[bool]):
        prefix = "/realm/" + REALM
        path = request.path[len(prefix):] if request.path.startswith(prefix) else request.path
        authorization = request.header("Authorization")
        authorized = authorization is not None and authorization.startswith("DPoP ") and request.header("DPoP") is not None
        if request.method == "POST" and path == "/oauth2/token":
            if self.token_refused:
                return _json(400, {"error": "invalid_grant", "error_description": "no key is registered for the PEP"})
            if self.token_nonce_first and not nonce_asked[0]:
                nonce_asked[0] = True
                status, body, headers = _json(400, {"error": "use_dpop_nonce"})
                headers.append(("DPoP-Nonce", "n-token"))
                return status, body, headers
            tokens[0] += 1
            scope = request.form("scope") or ""
            return _json(200, {"access_token": "tok-" + scope + "-" + str(tokens[0]), "token_type": "DPoP", "expires_in": 300})
        if not authorized:
            status, body, headers = _json(401, {"error": "invalid_token"})
            headers.append(("WWW-Authenticate", 'DPoP error="invalid_token"'))
            return status, body, headers
        if request.method == "POST" and path == "/xacml/pep/register":
            return _json(self.register_status, {"registered": True, "name": NAME, "created": True, "identity": IDENTITY})
        if request.method == "POST" and path == "/xacml/pep/heartbeat":
            return _json(self.heartbeat_status, {
                "acknowledged": True,
                "name": NAME,
                "syncToken": self.policy_token,
                "current": self.heartbeat_current,
                "action": "",
            })
        if request.method == "GET" and path == "/xacml/pep/policies":
            if self.policy_answers:
                scripted = self.policy_answers.popleft()
                if scripted.status == 304:
                    return 304, "", list(scripted.headers)
                code, text, headers = _json(scripted.status, scripted.body)
                headers.extend(scripted.headers)
                return code, text, headers
            etag = '"' + self.policy_token + '"'
            revised = [] if self.policy_revision is None else [("Policy-Revision", str(self.policy_revision))]
            if etag == request.header("If-None-Match"):
                return 304, "", [("ETag", etag)] + revised
            body = policy_set(self.policy_token, self.policies, self.policy_revision)
            status, text, headers = _json(200, body)
            headers.append(("ETag", etag))
            headers.extend(revised)
            return status, text, headers
        if request.method == "GET" and path == "/xacml/pep/authzen-catalogue":
            etag = '"' + self.catalogue_token + '"'
            if etag == request.header("If-None-Match"):
                return 304, "", [("ETag", etag)]
            settings = {
                "enabled": True,
                "resolveSubjectTypes": ["user"],
                "batchEnabled": True,
                "maxEvaluations": 100,
                "maxBodyBytes": 65536,
                "returnReasons": False,
                "obligationsProfile": self.obligations_profile,
                "tokenExchange": False,
                "tokenExchangeDetailTypes": [],
                "tokenExchangeTokenTypes": [],
            }
            body = {
                "syncToken": self.catalogue_token,
                "realm": REALM,
                "apiObject": None,
                "rows": list(self.catalogue_rows),
                "leftOut": 0,
                "settings": settings,
                "note": "",
            }
            status, text, headers = _json(200, body)
            headers.append(("ETag", etag))
            return status, text, headers
        if request.method == "POST" and path == "/xacml/pip":
            return 200, self.pip_answer, [("Content-Type", "application/xml")]
        if request.method == "POST" and path == "/access/v1/evaluation":
            scripted = self.evaluations.popleft() if self.evaluations else None
            status = self.evaluation_status if scripted is None else scripted.status
            value = self.evaluation_body if scripted is None else scripted.body
            code, text, headers = _json(status, value)
            if scripted is not None:
                headers.extend(scripted.headers)
            return code, text, headers
        if request.method == "POST" and path == "/admin-api/pep-audit":
            parsed = request.json()
            events = parsed.get("events") if is_object(parsed) else None
            last = 0
            if is_array(events) and events:
                seq = events[-1].get("seq") if is_object(events[-1]) else None
                if is_integral(seq):
                    last = seq
            return _json(200, {"acknowledged": last, "recorded": 1, "duplicates": 0, "ignored": 0, "recording": True})
        return _json(404, {"error": "not_found"})


def policy_set(token: str, policies: list, revision: int | None) -> dict:
    """The body of a 200 to the policy pull; revision None is a server from
    before revisions."""
    body = {
        "syncToken": token,
        "root": "root",
        "policies": list(policies),
        "withheld": [],
        "note": "",
    }
    if revision is not None:
        body["revision"] = revision
    return body


def policy_answer(token: str, policies: list, revision: int | None) -> Scripted:
    """A scripted 200 to the policy pull, with the ETag and Policy-Revision
    headers a server sends."""
    headers = [("ETag", '"' + token + '"')]
    if revision is not None:
        headers.append(("Policy-Revision", str(revision)))
    return Scripted(200, policy_set(token, policies, revision), headers)


def _json(status: int, value) -> tuple[int, str, list[tuple[str, str]]]:
    from iya_pep.jsonutil import dumps
    text = "null" if value is None else dumps(value)
    return status, text, [("Content-Type", "application/json")]


class Stub:
    def __init__(self) -> None:
        self.script = Script()
        self._seen: list[Seen] = []
        self._seen_lock = threading.Lock()
        self._tokens = 0
        self._nonce_asked = False
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.stub = self
        self._server.daemon_threads = True
        port = self._server.server_address[1]
        self.base = "http://127.0.0.1:" + str(port) + "/realm/" + REALM
        self._thread = threading.Thread(target=self._server.serve_forever, name="iya-pep-stub", daemon=True)
        self._thread.start()

    def seen(self, path_ends: str) -> list[Seen]:
        with self._seen_lock:
            return [one for one in self._seen if one.path.endswith(path_ends)]

    def count(self, path_ends: str) -> int:
        return len(self.seen(path_ends))

    def wait_until(self, seconds: float, condition) -> bool:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if condition(self):
                return True
            time.sleep(0.05)
        return bool(condition(self))

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)

    def __enter__(self) -> "Stub":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def _record(self, seen: Seen) -> tuple[int, str, list[tuple[str, str]]]:
        with self._seen_lock:
            self._seen.append(seen)
        with self.script.lock:
            tokens = [self._tokens]
            asked = [self._nonce_asked]
            reply = self.script.answer(seen, tokens, asked)
            self._tokens = tokens[0]
            self._nonce_asked = asked[0]
            return reply


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def _handle(self) -> None:
        try:
            length_text = self.headers.get("Content-Length")
            raw = b""
            if length_text and length_text != "0":
                raw = self.rfile.read(int(length_text))
            path = self.path
            query = ""
            if "?" in path:
                path, query = path.split("?", 1)
            headers = []
            for key, value in self.headers.items():
                headers.append((key, value))
            seen = Seen(self.command, path, query, headers, raw.decode("utf-8", "replace"))
            status, body, extra = self.server.stub._record(seen)
            data = body.encode("utf-8")
            self.send_response(status)
            for key, value in extra:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            try:
                self.send_error(500)
            except Exception:
                pass

    def log_message(self, fmt: str, *args) -> None:
        return


def orders_policy(read_allowed: bool) -> dict:
    action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
    subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
    string = "http://www.w3.org/2001/XMLSchema#string"
    read = ('<Rule RuleId="read" Effect="Permit">' + _action_is("read", action, string) + "</Rule>") if read_allowed else ""
    document = (
        '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" '
        'RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>'
        + read
        + '<Rule RuleId="delete" Effect="Permit">' + _action_is("delete", action, string) + _subject_has("urn:example:dept", "eng", subject, string) + "</Rule>"
        + '<Rule RuleId="update" Effect="Permit">' + _action_is("update", action, string) + _subject_has("urn:example:acr", "urn:example:mfa", subject, string) + "</Rule></Policy>"
    )
    return _policy("orders", document)


def caller_policy(caller: str) -> dict:
    action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
    environment = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"
    string = "http://www.w3.org/2001/XMLSchema#string"
    document = (
        '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="caller" Version="1.0" '
        'RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>'
        '<Rule RuleId="who" Effect="Permit">' + _action_is("who", action, string)
        + '<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="'
        + string + '">' + caller + '</AttributeValue><AttributeDesignator Category="' + environment
        + '" AttributeId="urn:sts:xacml:authzen:caller" DataType="' + string
        + '" MustBePresent="false"/></Apply></Condition></Rule></Policy>'
    )
    return _policy("caller", document)


def revised(row: dict, revision: int) -> dict:
    """A policy row carrying the revision at which it last changed."""
    out = dict(row)
    out["revision"] = revision
    return out


def _policy(policy_id: str, document: str) -> dict:
    return {
        "name": policy_id,
        "policyId": policy_id,
        "kind": "Policy",
        "version": "1.0",
        "combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit",
        "isRoot": True,
        "description": "",
        "document": document,
    }


def _action_is(name: str, action: str, string: str) -> str:
    return (
        '<Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="'
        + string + '">' + name + '</AttributeValue><AttributeDesignator Category="' + action
        + '" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="' + string
        + '" MustBePresent="false"/></Match></AllOf></AnyOf></Target>'
    )


def _subject_has(attribute: str, value: str, subject: str, string: str) -> str:
    return (
        '<Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="'
        + string + '">' + value + '</AttributeValue><AttributeDesignator Category="' + subject
        + '" AttributeId="' + attribute + '" DataType="' + string + '" MustBePresent="false"/></Apply></Condition>'
    )


def local_stub() -> Stub:
    stub = Stub()
    with stub.script.lock:
        stub.script.policies.append(orders_policy(True))
        stub.script.catalogue_rows.append({"object": "subject", "property": "acr", "attributeId": "urn:example:acr"})
    return stub
