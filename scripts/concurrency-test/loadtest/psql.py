"""Read-only SQL through psql inside the database container.

Uses the documented method (``docker exec -i open-kritt-db sh -c
'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U $POSTGRES_USER -d
$POSTGRES_DB -At -F"|"'``) with the SQL on stdin, so no credential ever
appears in this process, its arguments or its output. Every statement is
checked to be a single SELECT/WITH query and the session runs with
``default_transaction_read_only=on``. Rows come back as one JSON array.
"""

from __future__ import annotations

import json
import re
from typing import Optional

from .cmd import CommandRunner

FORBIDDEN = re.compile(
    r"\b(insert|update|delete|merge|alter|drop|create|truncate|grant|revoke|copy|call|do|vacuum|analyze|"
    r"reindex|cluster|comment|lock|listen|notify|refresh|security|set|reset|begin|commit|rollback|"
    r"pg_terminate_backend|pg_cancel_backend|pg_reload_conf|lo_import|lo_export|dblink|pg_read_file|"
    r"pg_ls_dir|pg_sleep|nextval|setval|set_config|pg_advisory_\w+|pg_try_advisory_\w+|pg_write_\w+|"
    r"pg_switch_wal|pg_promote|pg_rotate_logfile)\b",
    re.IGNORECASE,
)

PSQL_SCRIPT = (
    'PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=30000" '
    'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 '
    '-U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F"|"'
)


class ReadOnlyViolation(ValueError):
    pass


class QueryError(RuntimeError):
    pass


def _strip_literals(sql: str) -> str:
    sql = re.sub(r"--[^\n]*", " ", sql)
    sql = re.sub(r"/\*.*?\*/", " ", sql, flags=re.DOTALL)
    return re.sub(r"'(?:[^']|'')*'", "''", sql)


def assert_select_only(sql: str) -> str:
    """Return the statement without a trailing semicolon, or raise ReadOnlyViolation."""

    text = sql.strip().rstrip(";").strip()
    bare = _strip_literals(text)
    if ";" in bare:
        raise ReadOnlyViolation("only one statement is allowed")
    if not re.match(r"^\s*(select|with)\b", bare, re.IGNORECASE):
        raise ReadOnlyViolation("only SELECT or WITH queries are allowed")
    match = FORBIDDEN.search(bare)
    if match:
        raise ReadOnlyViolation(f"forbidden keyword in a read-only query: {match.group(0)}")
    return text


class Psql:
    def __init__(self, container: str = "open-kritt-db", runner: Optional[CommandRunner] = None, timeout: float = 60.0):
        self.container = container
        self.runner = runner or CommandRunner()
        self.timeout = timeout

    def query(self, sql: str) -> list:
        statement = assert_select_only(sql)
        wrapped = f"SELECT coalesce(json_agg(q), '[]'::json) FROM ({statement}) AS q;\n"
        result = self.runner.run(
            ["docker", "exec", "-i", self.container, "sh", "-c", PSQL_SCRIPT], input_text=wrapped, timeout=self.timeout
        )
        if result.returncode != 0:
            # psql errors name the failing SQL, never a credential; keep the first line only.
            first = (result.stderr or "").strip().splitlines()[:1]
            raise QueryError(f"psql exit {result.returncode}: {first[0] if first else 'no message'}")
        text = result.stdout.strip()
        if not text:
            return []
        try:
            rows = json.loads(text)  # json_agg output can span lines
        except ValueError as exc:
            raise QueryError("psql returned output that is not JSON") from exc
        return rows if isinstance(rows, list) else []

    def scalar(self, sql: str, key: str):
        rows = self.query(sql)
        return rows[0].get(key) if rows else None
