# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

from iya_pep.records import BUFFER, Records, civil_from_days, now_rfc3339


def test_days_become_dates():
    assert civil_from_days(0) == (1970, 1, 1)
    assert civil_from_days(20_454) == (2026, 1, 1)
    assert civil_from_days(11_016) == (2000, 2, 29)
    assert now_rfc3339().endswith("Z")


def test_a_full_queue_drops_the_oldest():
    records = Records("i")
    for _ in range(BUFFER + 3):
        records.push({"kind": "authzen"})
    assert records.queued() == BUFFER
    assert records.counts()[1] == 3
