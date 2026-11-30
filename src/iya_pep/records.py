# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Decision records a local PEP pushes to POST /admin-api/pep-audit."""

from __future__ import annotations

import threading
import time
from collections import deque

from iya_pep.credential import Audience
from iya_pep.errors import PepException
from iya_pep.http import Body
from iya_pep.jsonutil import copy, is_integral, is_object

BATCH = 500
BUFFER = 10_000


class Records:
    def __init__(self, instance: str) -> None:
        self._instance = instance
        self._lock = threading.Lock()
        self._queue: deque[dict] = deque()
        self._seq = 0
        self._dropped = 0
        self._shipped = 0

    def push(self, record) -> None:
        copied = {} if record is None else copy(record)
        if not is_object(copied):
            copied = {}
        with self._lock:
            self._seq += 1
            copied["seq"] = self._seq
            copied["at"] = now_rfc3339()
            if len(self._queue) >= BUFFER:
                self._queue.popleft()
                self._dropped += 1
            self._queue.append(copied)

    def queued(self) -> int:
        with self._lock:
            return len(self._queue)

    def counts(self) -> tuple[int, int]:
        with self._lock:
            return self._shipped, self._dropped

    def ship(self, credential, url: str) -> int:
        with self._lock:
            batch = list(self._queue)[:BATCH]
        if not batch:
            return 0
        body = {"instance": self._instance, "events": batch}
        answer = credential.call(Audience.AUDIT, "POST", url, "application/json", [], Body.json(body))
        if answer.status != 200:
            text = "" if answer.body is None else answer.body
            if len(text) > 200:
                text = text[:200]
            raise PepException("refused", url + " answered " + str(answer.status) + ": " + text)
        json = answer.json()
        acknowledged = 0
        if is_object(json):
            ack = json.get("acknowledged")
            if is_integral(ack) and ack >= 0:
                acknowledged = ack
        with self._lock:
            before = len(self._queue)
            while self._queue:
                seq_node = self._queue[0].get("seq")
                if not is_integral(seq_node) or seq_node > acknowledged:
                    break
                self._queue.popleft()
            gone = before - len(self._queue)
            self._shipped += gone
            return gone


def now_rfc3339() -> str:
    millis = int(time.time() * 1000)
    if millis < 0:
        millis = 0
    secs = millis // 1000
    fraction = millis % 1000
    days = secs // 86_400
    rem = secs % 86_400
    year, month, day = civil_from_days(days)
    return f"{year:04d}-{month:02d}-{day:02d}T{rem // 3600:02d}:{(rem % 3600) // 60:02d}:{rem % 60:02d}.{fraction:03d}Z"


def civil_from_days(days: int) -> tuple[int, int, int]:
    """Howard Hinnant's days-from-civil inverse. Year, month, day."""
    z = days + 719_468
    era = z // 146_097
    doe = z % 146_097
    yoe = (doe - doe // 1460 + doe // 36_524 - doe // 146_096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (1 if month <= 2 else 0)
    return year, month, day
