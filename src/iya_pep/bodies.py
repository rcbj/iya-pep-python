# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The AuthZEN evaluation body both modes decide, and the objects read back."""

from __future__ import annotations

from iya_pep.credential import Audience
from iya_pep.errors import PepException
from iya_pep.http import Field
from iya_pep.jsonutil import copy, dumps, is_array, is_object, is_text
from iya_pep.obligation import Obligation


def root_of(property_path: str | None) -> str:
    if not property_path:
        return ""
    dot = property_path.find(".")
    return property_path if dot < 0 else property_path[:dot]


def evaluation_body(subject, access, application: str | None, supported: list[str] | None) -> dict:
    subject_json = {"type": subject.kind, "id": subject.id}
    if subject.properties:
        subject_json["properties"] = _object_of(subject.properties)
    action = {"name": access.action}
    if access.action_properties:
        action["properties"] = _object_of(access.action_properties)
    resource = {"type": access.resource_type, "id": access.resource_id}
    if access.resource_properties:
        resource["properties"] = _object_of(access.resource_properties)
    context = {}
    if access.context:
        for key, value in access.context.items():
            context[key] = value
    context["application"] = "" if application is None else application
    context.pop("supported_obligations", None)
    if supported:
        context["supported_obligations"] = list(supported)
    return {"subject": subject_json, "action": action, "resource": resource, "context": context}


def obligation_from(value) -> Obligation | None:
    if not is_object(value) or not is_text(value.get("id")):
        return None
    kind = value.get("type")
    properties = copy(value.get("properties")) if is_object(value.get("properties")) else {}
    return Obligation(value.get("id"), kind if is_text(kind) else "custom", properties)


def advice_from(value) -> Obligation | None:
    if not is_object(value) or not is_text(value.get("id")):
        return None
    properties: dict = {}
    attributes = value.get("attributes")
    if is_array(attributes):
        for attribute in attributes:
            if not is_object(attribute) or not is_text(attribute.get("id")):
                continue
            name = attribute.get("id")
            raw = attribute.get("value") if "value" in attribute else None
            if raw is None:
                continue
            text = raw if is_text(raw) else dumps(raw)
            existing = properties.get(name)
            if existing is None:
                properties[name] = text
            elif is_array(existing):
                existing.append(text)
            else:
                properties[name] = [existing, text]
    obligation_id = value.get("id")
    return Obligation(obligation_id, obligation_id, properties)


class Fresh:
    def __init__(self, token: str, roots: set[str]) -> None:
        self.token = token
        self.roots = roots


def pull_subject_roots(credential, base: str, token: str | None) -> Fresh | None:
    url = base + "/xacml/pep/authzen-catalogue"
    extra = []
    if token:
        extra.append(Field("If-None-Match", '"' + token + '"'))
    answer = credential.call(Audience.PEP, "GET", url, "application/json", extra, None)
    if answer.status == 304 and token:
        return None
    if answer.status != 200:
        raise PepException("refused", "the catalogue pull answered " + str(answer.status))
    json = answer.json()
    if not is_object(json):
        raise PepException("policy", "the catalogue pull is not JSON")
    rows = json.get("rows")
    if not is_array(rows):
        raise PepException("policy", "the catalogue pull has no rows array")
    roots: set[str] = set()
    for row in rows:
        if is_object(row) and row.get("object") == "subject" and is_text(row.get("property")):
            roots.add(root_of(row.get("property")))
    sync = json.get("syncToken")
    fresh_token = sync if is_text(sync) else ""
    return Fresh(fresh_token, roots)


def _object_of(mapping: dict) -> dict:
    return dict(mapping)
