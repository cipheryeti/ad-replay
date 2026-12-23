from ad_replay import scenario


def _last(log):
    return log[-1]


def test_baseline_none_accepts():
    log = scenario.PassTheHashScenario().run("none")
    assert _last(log).step == "dc"
    assert _last(log).outcome == "ACCEPT"


def test_ntlm_disabled_refuses_before_dc_decision():
    log = scenario.PassTheHashScenario().run("ntlm_disabled")
    steps = [e.step for e in log]
    assert "dc" not in steps  # never reaches a DC decision
    assert _last(log).outcome == "REFUSED"


def test_protected_users_rejects_at_dc():
    log = scenario.PassTheHashScenario().run("protected_users")
    assert _last(log).step == "dc"
    assert _last(log).outcome == "REJECT"
    assert "protected" in _last(log).detail["reason"].lower()


def test_password_changed_rejects_old_hash():
    log = scenario.PassTheHashScenario().run("password_changed")
    assert _last(log).step == "dc"
    assert _last(log).outcome == "REJECT"


def test_long_password_still_accepts():
    # the point: a longer password does NOT stop pass-the-hash
    log = scenario.PassTheHashScenario().run("long_password")
    assert _last(log).step == "dc"
    assert _last(log).outcome == "ACCEPT"


def test_same_seed_produces_identical_events():
    a = scenario.PassTheHashScenario(seed=7).run("none")
    b = scenario.PassTheHashScenario(seed=7).run("none")
    assert a.to_list() == b.to_list()


def test_different_seed_changes_server_challenge():
    a = scenario.PassTheHashScenario(seed=1).run("none")
    b = scenario.PassTheHashScenario(seed=2).run("none")
    ca = next(e for e in a if e.step == "challenge")
    cb = next(e for e in b if e.step == "challenge")
    assert ca.detail["server_challenge"] != cb.detail["server_challenge"]


def test_replay_finds_first_difference_for_protected_users():
    scen = scenario.PassTheHashScenario()
    log_a, log_b, diff = scenario.replay(scen, "none", "protected_users")
    assert diff is not None
    assert diff.step == "dc"
    assert diff.a_outcome == "ACCEPT"
    assert diff.b_outcome == "REJECT"


def test_replay_long_password_has_no_difference():
    scen = scenario.PassTheHashScenario()
    _a, _b, diff = scenario.replay(scen, "none", "long_password")
    assert diff is None  # defence did not change the outcome


def test_all_defences_listed():
    assert scenario.DEFENCES[0] == "none"
    assert set(scenario.DEFENCES) == {
        "none",
        "ntlm_disabled",
        "protected_users",
        "password_changed",
        "long_password",
    }
