"""PostgreSQL check for ``pause_assessment`` (see test_assessment_store_postgres.py for setup)."""

import pytest
from test_assessment_store_postgres import DATABASE_URL, create_assessment
from test_assessment_store_postgres import conn as conn  # noqa: F401 - fixture
from test_assessment_store_postgres import store as store  # noqa: F401 - fixture

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="OPENKRITT_TEST_DATABASE_URL is not set")


def test_waiting_too_long_for_an_account_stops_the_assessment_resumably(conn, store):  # noqa: F811
    assessment_id = create_assessment(conn)
    store.mark_running(conn, assessment_id)
    store.pause_assessment(conn, assessment_id, "Paused: Waiting for an account with daybreak_blue.")
    row = store.load_assessment(conn, assessment_id)
    assert row["status"] == "stopped", "stopped assessments are resumed from where they stopped"
    assert row["error"].startswith("Paused: Waiting for an account")

    finished = create_assessment(conn)
    store.mark_running(conn, finished)
    store.complete_assessment(conn, finished)
    store.pause_assessment(conn, finished, "Paused: late")
    assert store.load_assessment(conn, finished)["status"] == "completed", "finished assessments stay finished"
