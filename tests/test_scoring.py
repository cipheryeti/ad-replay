from ad_replay import scoring
from ad_replay.ai import detector


def test_rule_based_detects_all_four_attacks():
    card = scoring.score_detector(detector.rule_based_detect)
    assert card.detected_correct == 4
    assert card.evidence_valid == 4


def test_rule_based_false_positives_on_legit_ntlm_login():
    # Honest result: a legitimate NTLM login is byte-identical to pass-the-hash,
    # so the structural baseline raises a false alarm. This motivates something
    # smarter than pure rules.
    card = scoring.score_detector(detector.rule_based_detect)
    assert card.false_positives == 1


def test_scorecard_has_a_row_per_case():
    card = scoring.score_detector(detector.rule_based_detect)
    assert len(card.rows) == 5  # 4 attacks + 1 benign


def test_results_markdown_marks_ai_not_measured_when_no_model():
    md = scoring.results_markdown(ai_card=None)
    assert "not measured" in md
    assert "Rule-based" in md


def test_results_markdown_includes_measured_numbers():
    md = scoring.results_markdown(ai_card=None)
    assert "4/4" in md or "4 / 4" in md
