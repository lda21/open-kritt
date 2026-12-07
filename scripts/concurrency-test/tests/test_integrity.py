from loadtest.integrity import (
    check_assessment_jobs,
    check_scan_units,
    combine,
    reruns_after_success,
    resume_check,
)


def job(id_, key, status, started="2026-12-07 10:00:00+00", updated="2026-12-07 10:05:00+00", **extra):
    return {
        "id": id_,
        "scan_id": 1,
        "unit_key": key,
        "status": status,
        "started_at": started,
        "updated_at": updated,
        **extra,
    }


SCAN_DONE = {"item_id": 1, "status": "completed", "jobs_started": 3}


def types(result):
    return sorted(p["type"] for p in result["problems"])


def test_clean_scan_passes():
    steps = [job(1, "10:0::1", "completed"), job(2, "11:5:step_results:1", "failed")]
    posts = [job(3, "dedupe:0", "completed")]
    results = [{"unit_key": "10:0::1", "result_rows": 2, "result_writes": 1, "invalid_rows": 0}]
    vulns = []
    result = check_scan_units(SCAN_DONE, steps, posts, results, vulns)
    assert result["problems"] == [] and result["warnings"] == []
    assert result["counts"]["units_completed"] == 2 and result["counts"]["units_failed"] == 1


def test_duplicate_unit_and_rerun_after_completion_are_reported():
    steps = [
        job(1, "10:0::1", "completed", started="2026-12-07 10:00:00+00", updated="2026-12-07 10:01:00+00"),
        job(2, "10:0::1", "completed", started="2026-12-07 10:02:00+00", updated="2026-12-07 10:03:00+00"),
    ]
    result = check_scan_units({**SCAN_DONE, "jobs_started": 1}, steps, [], [], [])
    assert types(result) == ["duplicate_completed", "rerun_after_completion"]


def test_retry_after_failure_is_not_a_duplicate():
    steps = [
        job(1, "10:0::1", "interrupted", started="2026-12-07 10:00:00+00", updated="2026-12-07 10:01:00+00"),
        job(2, "10:0::1", "completed", started="2026-12-07 10:02:00+00", updated="2026-12-07 10:03:00+00"),
    ]
    assert check_scan_units({**SCAN_DONE, "jobs_started": 1}, steps, [], [], [])["problems"] == []


def test_lost_units_are_reported():
    steps = [job(1, "10:0::1", "running"), job(2, "10:1::1", "interrupted")]
    result = check_scan_units({**SCAN_DONE, "jobs_started": 2}, steps, [], [], [])
    assert types(result) == ["lost_interrupted", "lost_running"]
    # The same rows in a scan that is still running are work in progress, not lost.
    active = check_scan_units({"item_id": 1, "status": "running", "jobs_started": 2}, steps, [], [], [])
    assert active["problems"] == []


def test_duplicate_result_writes_orphans_and_invalid_rows():
    steps = [job(1, "10:0::1", "completed")]
    results = [
        {"unit_key": "10:0::1", "result_rows": 4, "result_writes": 2, "invalid_rows": 0},
        {"unit_key": "10:9::1", "result_rows": 1, "result_writes": 1, "invalid_rows": 1},
    ]
    vulns = [{"metadata_id": 77, "result_rows": 1, "result_writes": 1, "invalid_rows": 0}]
    posts = [job(5, "post_script:3:4", "completed", invalid_output=True)]
    result = check_scan_units({**SCAN_DONE, "jobs_started": 2}, steps, posts, results, vulns)
    assert types(result) == [
        "duplicate_result_write",
        "invalid_output",
        "invalid_output",
        "orphan_results",
        "orphan_results",
    ]


def test_jobs_started_mismatch_is_a_warning():
    result = check_scan_units({**SCAN_DONE, "jobs_started": 5}, [job(1, "a", "completed")], [], [], [])
    assert result["warnings"] and not result["problems"]


def test_assessment_lost_and_duplicate_jobs():
    jobs = [
        {"id": 1, "unit_key": "validation:f1", "status": "completed", "attempts": 1},
        {"id": 2, "unit_key": "validation:f2", "status": "running", "attempts": 1},
        {"id": 3, "unit_key": "validation:f3", "status": "pending", "attempts": 0},
        {"id": 4, "unit_key": "validation:f3", "status": "completed", "attempts": 1, "invalid_output": True},
    ]
    result = check_assessment_jobs({"item_id": 9, "status": "completed"}, jobs)
    assert types(result) == ["duplicate_unit", "invalid_output", "lost_pending", "lost_running"]
    ok = check_assessment_jobs({"item_id": 9, "status": "running"}, jobs[:3])
    assert ok["problems"] == []


def test_rerun_after_success_from_audit_attempts():
    events = [
        {"id": 1, "job_kind": "assessment_validation", "job_id": 5, "event": "attempt_started"},
        {
            "id": 2,
            "job_kind": "assessment_validation",
            "job_id": 5,
            "event": "attempt_finished",
            "outcome": "rate_limited",
        },
        {"id": 3, "job_kind": "assessment_validation", "job_id": 5, "event": "attempt_started"},
        {
            "id": 4,
            "job_kind": "assessment_validation",
            "job_id": 5,
            "event": "attempt_finished",
            "outcome": "succeeded",
        },
        {"id": 5, "job_kind": "step", "job_id": 6, "event": "attempt_finished", "outcome": "succeeded"},
        {"id": 6, "job_kind": "step", "job_id": 6, "event": "attempt_started"},
    ]
    problems = reruns_after_success(events)
    assert [p["unit"] for p in problems] == ["job:6"]
    combined = combine([check_scan_units(SCAN_DONE, [], [], [], [])], problems)
    assert not combined["ok"] and combined["problems_by_type"] == {"rerun_after_success": 1}


def test_resume_check_detects_rerun_and_lost_units():
    before = {"a": "completed", "b": "running", "c": "completed"}
    after = [
        job(1, "a", "completed", started="2026-12-07 10:00:00+00"),
        job(2, "b", "interrupted", started="2026-12-07 10:01:00+00"),
        job(3, "b", "completed", started="2026-12-07 10:20:00+00"),
        job(4, "c", "completed", started="2026-12-07 10:00:00+00"),
    ]
    ok = resume_check(before, after, "2026-12-07 10:10:00+00", "2026-12-07 10:15:00+00")
    assert ok["ok"] and ok["units_completed_before"] == 2 and ok["units_running_at_pause"] == 1
    rerun = after + [job(5, "c", "running", started="2026-12-07 10:21:00+00")]
    bad = resume_check(before, rerun, "2026-12-07 10:10:00+00", "2026-12-07 10:15:00+00")
    assert bad["rerun_units"] == ["c"] and not bad["ok"]
    lost = resume_check({"z": "running"}, [], "2026-12-07 10:10:00+00", "2026-12-07 10:15:00+00")
    assert lost["lost_units"] == ["z"]
