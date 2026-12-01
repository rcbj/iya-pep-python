# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Back-channel HTTP to the service. Redirects are not followed."""

from __future__ import annotations

import http.client
import ssl
from urllib.parse import quote, urlsplit

from iya_pep.errors import PepException
from iya_pep.jsonutil import dumps

MAX_BODY = 8 * 1024 * 1024
USER_AGENT = "iya-pep-python/0.1.0"


class Field:
    def __init__(self, name: str, value: str | None) -> None:
        self.name = name
        self.value = "" if value is None else value


class Answer:
    def __init__(self) -> None:
        self.status = 0
        self.content_type = ""
        self.body = ""
        self.dpop_nonce = ""
        self.www_authenticate = ""
        self.etag = ""
        self.headers: list[tuple[str, str]] = []

    def header(self, name: str) -> str | None:
        """The first value of a response header, by name in any case."""
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return None

    def json(self):
        from iya_pep.jsonutil import loads
        return loads(self.body)


class Body:
    def __init__(self, kind: str, json_value, form: list[Field] | None, xml: str | None) -> None:
        self.kind = kind
        self.json = json_value
        self.form = form
        self.xml = xml

    @staticmethod
    def json(value) -> "Body":
        return Body("json", value, None, None)

    @staticmethod
    def form(fields: list[Field]) -> "Body":
        return Body("form", None, fields, None)

    @staticmethod
    def xml(xml: str) -> "Body":
        return Body("xml", None, None, xml)


class HttpClient:
    def __init__(self, timeout_seconds: float, context: ssl.SSLContext | None) -> None:
        self.timeout = timeout_seconds
        self.context = context

    @staticmethod
    def create(ca: str | None, timeout_seconds: float) -> "HttpClient":
        return HttpClient(timeout_seconds, _trust(ca))

    def send(self, method: str, url: str, headers: list[Field] | None, body: Body | None) -> Answer:
        try:
            parts = urlsplit(url)
            host = parts.hostname
            if host is None:
                raise PepException("transport", url + ": the URL has no host")
            port = parts.port
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            if parts.scheme == "https":
                connection = http.client.HTTPSConnection(host, port or 443, timeout=self.timeout, context=self.context)
            else:
                connection = http.client.HTTPConnection(host, port or 80, timeout=self.timeout)
            header_list = [("User-Agent", USER_AGENT)]
            if headers:
                header_list.extend((header.name, header.value) for header in headers)
            payload = None
            if body is None:
                payload = b"" if method == "POST" else None
            elif body.kind == "json":
                header_list.append(("Content-Type", "application/json"))
                payload = ("null" if body.json is None else dumps(body.json)).encode("utf-8")
            elif body.kind == "form":
                header_list.append(("Content-Type", "application/x-www-form-urlencoded"))
                payload = encode_form(body.form).encode("utf-8")
            else:
                header_list.append(("Content-Type", "application/xml"))
                payload = (body.xml or "").encode("utf-8")
            connection.request(method, path, body=payload, headers=dict(header_list))
            response = connection.getresponse()
            answer = Answer()
            answer.status = response.status
            answer.content_type = response.getheader("content-type") or ""
            answer.dpop_nonce = response.getheader("dpop-nonce") or ""
            answer.etag = response.getheader("etag") or ""
            answer.headers = list(response.getheaders())
            answer.www_authenticate = ", ".join(value for name, value in response.getheaders() if name.lower() == "www-authenticate")
            raw = response.read(MAX_BODY + 1)
            connection.close()
            if len(raw) > MAX_BODY:
                raise PepException("transport", url + " answered more than " + str(MAX_BODY) + " bytes")
            answer.body = raw.decode("utf-8", errors="replace")
            return answer
        except PepException:
            raise
        except Exception as error:
            message = str(error) or type(error).__name__
            raise PepException("transport", url + ": " + message) from None


def htu(url: str | None) -> str:
    if url is None:
        return ""
    end = len(url)
    query = url.find("?")
    fragment = url.find("#")
    if query >= 0:
        end = min(end, query)
    if fragment >= 0:
        end = min(end, fragment)
    return url[:end]


def encode_form(fields: list[Field] | None) -> str:
    if not fields:
        return ""
    parts = []
    for field in fields:
        parts.append(_form_encode(field.name) + "=" + _form_encode(field.value or ""))
    return "&".join(parts)


def _form_encode(text: str) -> str:
    return quote(text, safe="*-._").replace("%20", "+")


def _trust(ca: str | None) -> ssl.SSLContext | None:
    if ca is None or not ca.strip():
        return None
    blocks = []
    for part in ca.split("-----END CERTIFICATE-----"):
        block = part.strip()
        if "BEGIN CERTIFICATE" not in block:
            continue
        pem = block + "\n-----END CERTIFICATE-----\n"
        if pem not in blocks:
            blocks.append(pem)
    if not blocks:
        raise PepException("config", "tlsCa holds no PEM certificate")
    try:
        context = ssl.create_default_context()
        context.load_verify_locations(cadata="".join(blocks))
        return context
    except PepException:
        raise
    except Exception as error:
        message = str(error)
        if "PEM" in message or "certificate" in message.lower():
            raise PepException("config", "tlsCa is not a PEM trust anchor") from None
        raise PepException("config", "tlsCa: " + message) from None
