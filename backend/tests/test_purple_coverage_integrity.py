from app.schemas.contracts import WazuhAlert
from app.services.purple import build_detection_gap_report


def test_duplicate_techniques_do_not_inflate_coverage() -> None:
    report = build_detection_gap_report(
        ["T1558.003", "T1558.003", "T1558.004"],
        [WazuhAlert(id="alert-1", rule={"description": "T1558.003 observed"})],
    )
    assert report.coverage_percent == 50.0
    assert [item.technique_id for item in report.observations] == ["T1558.003", "T1558.004"]
    assert report.gaps == ["T1558.004"]


def test_partial_technique_identifier_does_not_count_as_evidence() -> None:
    report = build_detection_gap_report(
        ["T1558.003"],
        [WazuhAlert(id="alert-1", rule={"description": "T1558.0039 observed"})],
    )
    assert report.coverage_percent == 0.0
    assert report.observations[0].evidence_count == 0


def test_technique_identifier_followed_by_punctuation_matches() -> None:
    report = build_detection_gap_report(
        ["T1558.003"],
        [WazuhAlert(id="alert-1", rule={"description": "Observed T1558.003."})],
    )
    assert report.coverage_percent == 100.0
    assert report.observations[0].alert_ids == ["alert-1"]


def test_empty_internal_analysis_is_not_reported_as_covered() -> None:
    report = build_detection_gap_report([], [])
    assert report.coverage_percent == 0.0
    assert report.observations == []
    assert report.gaps == []


def test_replayed_alert_identifier_is_counted_only_once() -> None:
    alert = WazuhAlert(id="alert-1", rule={"description": "T1558.003 observed"})
    report = build_detection_gap_report(["T1558.003"], [alert, alert.model_copy()])
    observation = report.observations[0]
    assert observation.evidence_count == 1
    assert observation.alert_ids == ["alert-1"]
    assert report.coverage_percent == 100.0


def test_anonymous_alerts_are_not_assumed_identical() -> None:
    alert = WazuhAlert(rule={"description": "T1558.003 observed"})
    report = build_detection_gap_report(["T1558.003"], [alert, alert.model_copy()])
    assert report.observations[0].evidence_count == 2
    assert report.observations[0].alert_ids == []
