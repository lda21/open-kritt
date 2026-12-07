import math

from loadtest.stats import jain_index, longest_true_run, parse_ts, percentile, sparkline, summarize


def test_percentile_uses_linear_interpolation():
    data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    assert percentile(data, 50) == 5.5
    assert math.isclose(percentile(data, 95), 9.55)
    assert percentile(data, 0) == 1
    assert percentile(data, 100) == 10
    assert percentile([42], 95) == 42
    assert percentile([], 50) is None
    assert percentile([None, 3, float("nan"), 1], 50) == 2


def test_summarize_reports_avg_p50_p95_and_extremes():
    s = summarize([10, 20, 30, 40])
    assert s["count"] == 4 and s["avg"] == 25 and s["p50"] == 25 and s["min"] == 10 and s["max"] == 40
    assert math.isclose(s["p95"], 38.5)
    assert summarize([])["avg"] is None


def test_jain_index_bounds():
    assert jain_index([3, 3, 3]) == 1.0
    assert math.isclose(jain_index([1, 0, 0, 0]), 0.25)
    assert math.isclose(jain_index([2, 1]), 9 / 10)
    assert jain_index([0, 0]) is None
    assert jain_index([]) is None


def test_longest_true_run_measures_starvation_intervals():
    samples = [(0, False), (5, True), (10, True), (15, True), (20, False), (25, True), (30, False)]
    assert longest_true_run(samples) == 15
    assert longest_true_run([(0, True), (60, True)]) == 60
    assert longest_true_run([]) == 0


def test_sparkline_scales_and_buckets():
    assert sparkline([0, 50, 100], low=0, high=100) == "▁▅█"
    assert sparkline([None, 1]) == " ▁"
    assert len(sparkline(list(range(500)), width=40)) == 40
    assert sparkline([]) == ""


def test_parse_ts_handles_postgres_text_formats():
    assert parse_ts("2026-12-07 10:00:00+00") == parse_ts("2026-12-07T10:00:00Z")
    assert parse_ts("2026-12-07 10:00:00.5+00") - parse_ts("2026-12-07 10:00:00+00") == 0.5
    assert parse_ts("2026-12-07 12:00:00+02") == parse_ts("2026-12-07 10:00:00+00")
    assert parse_ts("garbage") is None
    assert parse_ts(None) is None
