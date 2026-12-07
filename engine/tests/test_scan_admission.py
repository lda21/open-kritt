from types import SimpleNamespace

import pytest

from open_kritt_engine.db import Database
from open_kritt_engine.scan_admission import QUEUED_SCANS_FILL_SLOTS_SETTING, claim_scan_options


class RecordingConnection:
    def __init__(self, active_count):
        self.active_count = active_count
        self.statements = []

    def execute(self, sql, params=None):
        self.statements.append(sql)
        if "count(*) AS count" in sql:
            row = {"count": self.active_count}
        elif "status = 'queued'" in sql:
            row = {"id": 99, "status": "running"}
        else:
            row = None
        return SimpleNamespace(fetchone=lambda: row, fetchall=lambda: [])


def queued_admission_attempted(connection):
    return any("s.status = 'queued'" in sql for sql in connection.statements)


@pytest.mark.parametrize(
    ("active", "fill", "expected"),
    [(0, False, True), (1, False, False), (1, True, True), (3, True, False)],
)
def test_queued_scans_fill_free_slots_only_when_enabled(active, fill, expected):
    connection = RecordingConnection(active)
    Database("postgresql://unused").claim_scans(connection, max_concurrent_scans=3, queued_scans_fill_slots=fill)
    assert queued_admission_attempted(connection) is expected


def test_pending_scans_are_admitted_before_queued_scans():
    connection = RecordingConnection(1)
    Database("postgresql://unused").claim_scans(connection, max_concurrent_scans=3, queued_scans_fill_slots=True)
    pending = next(i for i, sql in enumerate(connection.statements) if "status = 'pending'" in sql)
    queued = next(i for i, sql in enumerate(connection.statements) if "s.status = 'queued'" in sql)
    assert pending < queued


def test_claim_options_are_empty_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv(QUEUED_SCANS_FILL_SLOTS_SETTING, raising=False)
    assert claim_scan_options(str(tmp_path)) == {}
    monkeypatch.setenv(QUEUED_SCANS_FILL_SLOTS_SETTING, "true")
    assert claim_scan_options(None) == {"queued_scans_fill_slots": True}
