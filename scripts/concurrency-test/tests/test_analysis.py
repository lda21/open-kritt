import pytest

from loadtest import queries
from loadtest.analysis import (
    GIB,
    MIB,
    AbortLimits,
    AbortState,
    account_limit_advice,
    check_abort,
    criteria,
    reservation_analysis,
    throughput_table,
)
from loadtest.psql import assert_select_only

LIMITS = AbortLimits(
    throttle_events=3,
    refusal_events=2,
    window_seconds=300,
    min_mem_available_bytes=2 * GIB,
    min_disk_free_bytes=25 * GIB,
    max_db_connections_pct=90,
    max_failure_rate=0.2,
    min_finished_for_failure_rate=10,
    max_oom_kills=0,
)
HEALTHY = {
    "host": {"mem_available": 30 * GIB, "disk_free": 300 * GIB},
    "db": {"connections_pct": 20.0},
    "runners": {"oom_kills_total": 0},
}


def test_no_abort_when_healthy():
    assert check_abort(LIMITS, AbortState(), HEALTHY, 1000) is None


def test_throttle_storm_counts_only_the_window():
    state = AbortState(throttles=[100, 800, 900])
    assert check_abort(LIMITS, state, HEALTHY, 1000) is None  # 100 is outside the 300 s window
    state.throttles.append(950)
    assert "throttle storm" in check_abort(LIMITS, state, HEALTHY, 1000)


def test_refusal_spike_aborts():
    assert "refusal" in check_abort(LIMITS, AbortState(refusals=[990, 995]), HEALTHY, 1000)


@pytest.mark.parametrize(
    "change, needle",
    [
        ({"host": {"mem_available": 1 * GIB, "disk_free": 300 * GIB}}, "memory available"),
        ({"host": {"mem_available": 30 * GIB, "disk_free": 10 * GIB}}, "disk free"),
        ({"db": {"connections_pct": 95.0}}, "database connections"),
        ({"runners": {"oom_kills_total": 1}}, "OOM"),
    ],
)
def test_resource_aborts(change, needle):
    assert needle in check_abort(LIMITS, AbortState(), {**HEALTHY, **change}, 1000)


def test_failure_rate_needs_a_minimum_sample():
    assert check_abort(LIMITS, AbortState(finished=5, failed=5), HEALTHY, 1000) is None
    assert "failure rate" in check_abort(LIMITS, AbortState(finished=20, failed=5), HEALTHY, 1000)
    assert check_abort(LIMITS, AbortState(finished=20, failed=4), HEALTHY, 1000) is None


def test_reservation_keep_with_arithmetic():
    peaks = [300 * MIB] * 40 + [400 * MIB] * 10
    result = reservation_analysis(
        peaks,
        reservation_mb=512,
        hard_cap_mb=1536,
        host_total_bytes=64 * GIB,
        reserve_gb=8,
        max_concurrency=15,
        large_repo_samples=25,
    )
    assert result["recommendation"] == "keep" and result["conclusive"]
    assert result["max_bytes"] == 400 * MIB
    assert result["worst_case_sum_bytes"] == 15 * 400 * MIB
    assert result["host_available_for_runners_bytes"] == 56 * GIB
    assert any("15 x 400.0 MiB = 5.9 GiB" in line for line in result["lines"])


def test_reservation_raise_when_p95_exceeds_it():
    peaks = [700 * MIB] * 50
    result = reservation_analysis(
        peaks,
        reservation_mb=512,
        hard_cap_mb=1536,
        host_total_bytes=64 * GIB,
        reserve_gb=8,
        max_concurrency=15,
        large_repo_samples=30,
    )
    assert result["recommendation"] == "raise"
    assert result["recommended_reservation_mb"] == 896  # 700 x 1.2 = 840 -> 896 (64 MiB steps)
    assert result["recommended_hard_cap_mb"] == 1536


def test_reservation_raise_cap_and_warn_on_host_shortfall():
    peaks = [1500 * MIB] * 50
    result = reservation_analysis(
        peaks,
        reservation_mb=1536,
        hard_cap_mb=1536,
        host_total_bytes=16 * GIB,
        reserve_gb=4,
        max_concurrency=15,
        large_repo_samples=30,
    )
    assert result["recommended_hard_cap_mb"] == 2048  # 1500 x 1.25 = 1875 -> 2048
    assert any("keep concurrency <= 8" in line for line in result["lines"])  # 12 GiB / 1500 MiB = 8


def test_reservation_is_provisional_without_large_repository_jobs():
    result = reservation_analysis(
        [300 * MIB] * 100,
        reservation_mb=512,
        hard_cap_mb=1536,
        host_total_bytes=64 * GIB,
        reserve_gb=8,
        max_concurrency=15,
        large_repo_samples=3,
    )
    assert not result["conclusive"]
    assert any("Too few large-repository jobs" in line for line in result["lines"])
    assert (
        reservation_analysis(
            [],
            reservation_mb=512,
            hard_cap_mb=1536,
            host_total_bytes=None,
            reserve_gb=2,
            max_concurrency=2,
            large_repo_samples=0,
        )["recommendation"]
        == "inconclusive"
    )


def level(n, tput, *, throttles=0, cpu=40.0, mem=0.5, psi=1.0, db=20.0, ooms=0):
    return {
        "level": n,
        "throughput_jobs_per_min": tput,
        "throttle_events": throttles,
        "cpu_pct_p95": cpu,
        "mem_available_fraction_min": mem,
        "psi_memory_some_max": psi,
        "psi_io_some_max": psi,
        "db_connections_pct_max": db,
        "oom_kills": ooms,
    }


LINEAR = [level(2, 2.0), level(4, 4.0), level(8, 8.0), level(12, 12.0), level(15, 15.0)]


def test_throughput_table_marginal_gain():
    table = throughput_table(LINEAR[:2] + [level(8, 6.0)])
    assert table[1]["marginal_per_added_job"] == 1.0
    assert table[2]["marginal_per_added_job"] == 0.5
    assert table[2]["scaling_efficiency"] == 0.75


def test_advice_recommends_raise_only_with_all_evidence():
    advice = account_limit_advice(LINEAR, current_limit=15)
    assert advice["raise_recommended"]
    assert "requires an operator decision" in advice["verdict"] and "unpublished" in advice["verdict"]
    assert "never changes" in advice["verdict"]


def test_advice_keeps_limit_when_scaling_flattens():
    flat = LINEAR[:4] + [level(15, 12.5)]
    assert not account_limit_advice(flat, current_limit=15)["raise_recommended"]


def test_advice_keeps_limit_on_any_throttle_at_12_or_15():
    throttled = LINEAR[:3] + [level(12, 12.0, throttles=1), level(15, 15.0)]
    advice = account_limit_advice(throttled, current_limit=15)
    assert not advice["raise_recommended"]
    assert any(c["check"] == "zero throttling at 12 and 15" and not c["ok"] for c in advice["checks"])


def test_advice_keeps_limit_without_resource_headroom_or_measurements():
    hot = LINEAR[:4] + [level(15, 15.0, cpu=92.0)]
    assert not account_limit_advice(hot, current_limit=15)["raise_recommended"]
    oom = LINEAR[:4] + [level(15, 15.0, ooms=1)]
    assert not account_limit_advice(oom, current_limit=15)["raise_recommended"]
    assert not account_limit_advice(LINEAR[:3], current_limit=15)["raise_recommended"]


def test_criteria_rows():
    rows = criteria(
        integrity_ok=True,
        oom_kills=0,
        longest_starvation_seconds=700,
        starvation_threshold_seconds=600,
        db_connections_pct_max=81,
        settings_restored=True,
        gate_ok=True,
    )
    result = {r["criterion"]: r["result"] for r in rows}
    assert result["no starvation beyond threshold"] == "FAIL"
    assert result["DB connections < 80% of max_connections"] == "FAIL"
    assert result["settings restored"] == "PASS" and result["per-account gate never exceeded"] == "PASS"


def test_every_generated_query_is_read_only():
    for sql in (
        queries.db_overview(),
        queries.item_state([1, 2], [3]),
        queries.item_state([], []),
        queries.finished_jobs([1], [2], "2026-12-07 10:00:00.123+00"),
        queries.audit_events([1], [2], 5),
        queries.runner_context([1], [2], [3]),
        queries.integrity_items([1], [2]),
        queries.integrity_step_jobs([1]),
        queries.integrity_post_jobs([1]),
        queries.integrity_step_results([1]),
        queries.integrity_vulnerabilities([1]),
        queries.integrity_assessment_jobs([1]),
        queries.audit_attempts([1], [2]),
    ):
        assert_select_only(sql)
    with pytest.raises(ValueError):
        queries.finished_jobs([1], [], "2026-12-07'; DROP TABLE x; --")
