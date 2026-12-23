import pytest

from ad_replay import krbscenario


def _last(log):
    return log[-1]


# --- Pass the Ticket -----------------------------------------------------
def test_ptt_without_defence_accepts_reused_ticket():
    log = krbscenario.PassTheTicketScenario().run("none")
    assert _last(log).step == "ap"
    assert _last(log).outcome == "ACCEPT"


def test_ptt_short_lifetime_rejects_expired_ticket():
    log = krbscenario.PassTheTicketScenario().run("short_lifetime")
    assert _last(log).outcome == "REJECT"
    assert "expire" in _last(log).detail.get("reason", "").lower()


def test_ptt_replay_first_difference():
    scen = krbscenario.PassTheTicketScenario()
    _a, _b, diff = krbscenario.replay(scen, "none", "short_lifetime")
    assert diff is not None


# --- Kerberoasting -------------------------------------------------------
def test_kerberoast_weak_password_cracks():
    log = krbscenario.KerberoastScenario().run("none")
    assert _last(log).step == "offline_crack"
    assert _last(log).outcome == "SUCCESS"


def test_kerberoast_strong_password_does_not_crack():
    log = krbscenario.KerberoastScenario().run("strong_service_password")
    assert _last(log).step == "offline_crack"
    assert _last(log).outcome == "FAIL"


def test_kerberoast_replay_first_difference_at_crack():
    scen = krbscenario.KerberoastScenario()
    _a, _b, diff = krbscenario.replay(scen, "none", "strong_service_password")
    assert diff is not None
    assert diff.step == "offline_crack"


# --- Golden Ticket -------------------------------------------------------
def test_golden_ticket_without_defence_accepts():
    log = krbscenario.GoldenTicketScenario().run("none")
    assert _last(log).step == "ap"
    assert _last(log).outcome == "ACCEPT"


def test_golden_ticket_rotate_krbtgt_rejects():
    log = krbscenario.GoldenTicketScenario().run("rotate_krbtgt")
    assert _last(log).outcome == "REJECT"


def test_golden_ticket_replay_first_difference_at_tgs():
    scen = krbscenario.GoldenTicketScenario()
    _a, _b, diff = krbscenario.replay(scen, "none", "rotate_krbtgt")
    assert diff is not None
    assert (diff.step, diff.a_outcome, diff.b_outcome) == ("tgs", "ok", "REJECT")


@pytest.mark.parametrize("name", krbscenario.SCENARIOS)
def test_unknown_defence_is_an_error_not_an_undefended_run(name):
    with pytest.raises(ValueError):
        krbscenario.SCENARIOS[name]().run("typo")


# --- determinism and registry -------------------------------------------
def test_same_seed_identical_events():
    a = krbscenario.GoldenTicketScenario(seed=3).run("none")
    b = krbscenario.GoldenTicketScenario(seed=3).run("none")
    assert a.to_list() == b.to_list()


def test_registry_lists_three_scenarios():
    assert set(krbscenario.SCENARIOS) == {
        "pass_the_ticket",
        "kerberoasting",
        "golden_ticket",
    }
