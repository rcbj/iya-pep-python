# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

from iya_pep.decision import Decision, Kind
from iya_pep.pep import Pep


def test_a_panic_while_deciding_is_unavailable_and_noted():
    noted = [""]

    def fail():
        raise RuntimeError("engine bug")

    failed = Pep.guarded(fail, lambda why: noted.__setitem__(0, why))
    assert failed.kind() is Kind.UNAVAILABLE
    assert "engine bug" in failed.why()
    assert "engine bug" in noted[0]
    assert failed.http_status() == 403
    ok = Pep.guarded(lambda: Decision.deny("policy"), lambda why: (_ for _ in ()).throw(RuntimeError("not noted")))
    assert ok == Decision.deny("policy")
