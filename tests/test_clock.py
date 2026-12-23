from ad_replay import clock


def test_now_is_8_byte_filetime():
    c = clock.Clock()
    assert len(c.now()) == 8


def test_clock_is_deterministic_for_same_start():
    a = clock.Clock(start_seconds=1000)
    b = clock.Clock(start_seconds=1000)
    assert a.now() == b.now()


def test_advance_changes_timestamp_forward():
    c = clock.Clock(start_seconds=0)
    t0 = c.now()
    c.advance(5)
    t1 = c.now()
    assert t1 != t0
    assert int.from_bytes(t1, "little") > int.from_bytes(t0, "little")
