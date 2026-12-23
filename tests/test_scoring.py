from ad_replay import scoring
from ad_replay.ai import detector


def test_rule_based_detects_all_four_attacks():
    card = scoring.score_detector(detector.rule_based_detect)
    assert card.detected_correct == 4
    assert card.evidence_valid == 4


def test_rule_based_has_no_false_positive_on_benign_logins():
    assert scoring.score_detector(detector.rule_based_detect).false_positives == 0


def test_scorecard_has_a_row_per_case():
    card = scoring.score_detector(detector.rule_based_detect)
    assert len(card.rows) == card.cases_total == 6  # 4 attacks + 2 benign


def test_invented_or_irrelevant_evidence_is_not_valid():
    invented = scoring.score_detector(lambda log: detector.Verdict("none", [1, 2, 3], invalid_citations=1))
    irrelevant = scoring.score_detector(lambda log: detector.Verdict("none", [1]))
    assert invented.evidence_valid == 0
    assert irrelevant.evidence_valid == 0


def test_results_markdown_marks_ai_not_measured_when_no_model():
    md = scoring.results_markdown(ai_card=None)
    assert "not measured" in md
    assert "Rule-based" in md


def test_results_markdown_includes_measured_numbers():
    md = scoring.results_markdown(ai_card=None)
    assert "4/4" in md or "4 / 4" in md
