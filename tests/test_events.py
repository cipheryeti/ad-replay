from ad_replay import events


def test_append_numbers_events_from_one():
    log = events.EventLog()
    log.add(step="negotiate", actor="client", summary="sent negotiate")
    log.add(step="challenge", actor="server", summary="sent challenge")
    assert [e.number for e in log] == [1, 2]
    assert log[0].step == "negotiate"


def test_event_records_outcome_and_detail():
    log = events.EventLog()
    log.add(step="dc", actor="dc", summary="decision", outcome="REJECT", detail={"reason": "x"})
    assert log[-1].outcome == "REJECT"
    assert log[-1].detail["reason"] == "x"


def test_first_difference_none_when_identical():
    a = events.EventLog()
    b = events.EventLog()
    for log in (a, b):
        log.add(step="dc", actor="dc", summary="d", outcome="ACCEPT")
    assert events.first_difference(a, b) is None


def test_first_difference_detects_outcome_change():
    a = events.EventLog()
    b = events.EventLog()
    a.add(step="negotiate", actor="client", summary="n", outcome="ok")
    b.add(step="negotiate", actor="client", summary="n", outcome="ok")
    a.add(step="dc", actor="dc", summary="decision", outcome="ACCEPT")
    b.add(step="dc", actor="dc", summary="decision", outcome="REJECT")
    diff = events.first_difference(a, b)
    assert diff is not None
    assert diff.number == 2
    assert diff.a_outcome == "ACCEPT"
    assert diff.b_outcome == "REJECT"


def test_first_difference_detects_missing_step():
    a = events.EventLog()
    b = events.EventLog()
    a.add(step="negotiate", actor="client", summary="n", outcome="ok")
    a.add(step="challenge", actor="server", summary="c", outcome="ok")
    b.add(step="negotiate", actor="client", summary="n", outcome="ok")
    # b stops early (e.g. NTLM disabled: server refuses before challenge)
    diff = events.first_difference(a, b)
    assert diff is not None
    assert diff.number == 2
