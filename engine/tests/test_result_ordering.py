import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from open_kritt_engine.post_processing import dedupe_batch, ranker_batch
from open_kritt_engine.result_ordering import finding_order_key, stable_finding_order


def finding(index):
    return {
        "summary": f"finding {index}",
        "vulnerability_type": ["XSS", "SQLi", "DoS"][index % 3],
        "file_path": f"src/module_{index % 7}.py",
        "line": (index * 37) % 500,
        "explanation": f"explanation {index}",
    }


def run_parallel(answers, *, workers, seed):
    """Simulate parallel jobs that store findings in completion order (id and rank grow)."""

    rows = []
    lock = threading.Lock()
    rng = random.Random(seed)
    delays = [rng.random() / 500 for _ in answers]

    def job(position):
        time.sleep(delays[position])
        with lock:
            next_id = len(rows) + 1
            rows.append({"id": next_id, "rank": next_id, "json_answer": answers[position]})

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(job, range(len(answers))))
    return rows


def contents(rows):
    return [row["json_answer"]["summary"] for row in rows]


def test_dedupe_and_ranker_batches_do_not_depend_on_completion_order():
    answers = [finding(index) for index in range(120)]
    observed_dedupe = set()
    observed_ranker = set()
    for workers, seed in ((1, 1), (4, 2), (16, 3), (32, 4)):
        rows = run_parallel(answers, workers=workers, seed=seed)
        for row in rows:
            row["dedupe_is_canonical"] = None
        _anchors, targets = dedupe_batch(rows)
        observed_dedupe.add(tuple(contents(targets)))

        for row in rows:
            row["dedupe_is_canonical"] = True
            row["bounty_rank"] = None
        _anchors, targets = ranker_batch(rows)
        observed_ranker.add(tuple(contents(targets)))
    assert len(observed_dedupe) == 1
    assert len(observed_ranker) == 1


def test_anchor_order_is_independent_of_insertion_order():
    answers = [finding(index) for index in range(30)]
    first = [{"id": i + 1, "rank": i + 1, "json_answer": a, "dedupe_is_canonical": True} for i, a in enumerate(answers)]
    shuffled = list(answers)
    random.Random(9).shuffle(shuffled)
    second = [
        {"id": i + 1, "rank": i + 1, "json_answer": a, "dedupe_is_canonical": True} for i, a in enumerate(shuffled)
    ]
    assert contents(dedupe_batch(first)[0]) == contents(dedupe_batch(second)[0])


def test_order_key_groups_by_location_and_tolerates_odd_values():
    rows = [
        {"id": 3, "json_answer": {"file_path": "b.py", "line": 1}},
        {"id": 2, "json_answer": {"file_path": "a.py", "line": "12"}},
        {"id": 1, "json_answer": {"file_path": "a.py", "line": 3}},
        {"id": 4, "json_answer": {"file_path": None, "line": True}},
        {"id": 5, "json_answer": "not a dict"},
    ]
    ordered = [row["id"] for row in stable_finding_order(rows)]
    assert set(ordered[:2]) == {4, 5}  # no location sorts first
    assert ordered[2:] == [1, 2, 3]
    assert finding_order_key({"id": "x"})[-1] == 0


def test_capped_anchors_are_independent_of_insertion_order():
    from open_kritt_engine.post_processing import DEDUPE_MAX_ANCHORS

    answers = [finding(index) for index in range(DEDUPE_MAX_ANCHORS + 40)]
    shuffled = list(answers)
    random.Random(5).shuffle(shuffled)
    target = {"id": 10_000, "json_answer": finding(7), "dedupe_is_canonical": None}

    def rows(ordered):
        return [
            {"id": i + 1, "rank": i + 1, "json_answer": a, "dedupe_is_canonical": True} for i, a in enumerate(ordered)
        ] + [target]

    first_anchors, _ = dedupe_batch(rows(answers))
    second_anchors, _ = dedupe_batch(rows(shuffled))
    assert len(first_anchors) == DEDUPE_MAX_ANCHORS
    assert contents(first_anchors) == contents(second_anchors)
