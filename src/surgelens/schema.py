"""SQLite schema and atomic upgrades for the audit database."""

from __future__ import annotations

import sqlite3

DEFAULT_DEVICE_KEY = "local"

# ---------------------------------------------------------------------------
# Schema DDL & v1 -> v2 Migration Definitions (Single Source of Truth)
# ---------------------------------------------------------------------------
_DDL_TABLES: dict[str, str] = {
    "collection_times": """
        CREATE TABLE IF NOT EXISTS collection_times (
            device_key TEXT NOT NULL,
            source TEXT NOT NULL,
            period_key TEXT NOT NULL,
            sampled_ns INTEGER NOT NULL,
            PRIMARY KEY (device_key, source, period_key)
        ) WITHOUT ROWID
    """,
    "runs": """
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT DEFAULT '',
            mode TEXT NOT NULL,
            profile_name TEXT DEFAULT '',
            device_name TEXT DEFAULT '',
            device_key TEXT DEFAULT '',
            engine_start_time REAL DEFAULT 0,
            engine_uptime REAL DEFAULT 0,
            benchmark_ns INTEGER DEFAULT 0,
            period TEXT DEFAULT '',
            notes TEXT DEFAULT ''
        )
    """,
    "final_hits_daily": """
        CREATE TABLE IF NOT EXISTS final_hits_daily (
            date TEXT NOT NULL,
            device_key TEXT NOT NULL DEFAULT 'local',
            hostname TEXT NOT NULL,
            policy TEXT NOT NULL,
            process TEXT NOT NULL,
            source TEXT NOT NULL,
            root_domain TEXT NOT NULL,
            rule_text TEXT DEFAULT 'FINAL',
            request_count INTEGER NOT NULL DEFAULT 0,
            up_bytes INTEGER NOT NULL DEFAULT 0,
            down_bytes INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            PRIMARY KEY (date, device_key, hostname, policy, process, source)
        )
    """,
    "rule_usage_state": """
        CREATE TABLE IF NOT EXISTS rule_usage_state (
            device_key TEXT NOT NULL DEFAULT 'local',
            profile_name TEXT NOT NULL DEFAULT '',
            sampled_ns INTEGER NOT NULL DEFAULT 0,
            rule_key TEXT NOT NULL,
            last_counter INTEGER NOT NULL,
            engine_start_time REAL NOT NULL DEFAULT 0,
            engine_uptime REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (device_key, profile_name, rule_key)
        )
    """,
    "rule_usage_daily": """
        CREATE TABLE IF NOT EXISTS rule_usage_daily (
            date TEXT NOT NULL,
            device_key TEXT NOT NULL DEFAULT 'local',
            profile_name TEXT NOT NULL DEFAULT '',
            rule_key TEXT NOT NULL,
            rule_text TEXT NOT NULL,
            source_file TEXT DEFAULT '',
            hit_delta INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (date, device_key, profile_name, rule_key)
        )
    """,
    "profile_rules": """
        CREATE TABLE IF NOT EXISTS profile_rules (
            device_key TEXT NOT NULL DEFAULT 'local',
            profile_name TEXT NOT NULL,
            rule_key TEXT NOT NULL,
            rule_text TEXT NOT NULL,
            line_order INTEGER NOT NULL DEFAULT 0,
            last_seen_at TEXT NOT NULL,
            PRIMARY KEY (device_key, profile_name, rule_key)
        )
    """,
    "domain_decisions": """
        CREATE TABLE IF NOT EXISTS domain_decisions (
            domain TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            note TEXT DEFAULT '',
            updated_at TEXT NOT NULL
        )
    """,
    "anomaly_events": """
        CREATE TABLE IF NOT EXISTS anomaly_events (
            date TEXT NOT NULL,
            device_key TEXT NOT NULL,
            engine_start INTEGER NOT NULL,
            request_id INTEGER NOT NULL,
            PRIMARY KEY (date, device_key, engine_start, request_id)
        ) WITHOUT ROWID
    """,
    "anomaly_hits_daily": """
        CREATE TABLE IF NOT EXISTS anomaly_hits_daily (
            date TEXT NOT NULL,
            device_key TEXT NOT NULL DEFAULT 'local',
            hostname TEXT NOT NULL,
            process TEXT NOT NULL,
            policy TEXT NOT NULL,
            rule_text TEXT DEFAULT '',
            fail_count INTEGER NOT NULL DEFAULT 0,
            request_count INTEGER NOT NULL DEFAULT 0,
            last_remark TEXT DEFAULT '',
            last_seen TEXT NOT NULL,
            PRIMARY KEY (date, device_key, hostname, process, policy)
        )
    """,
}

_DDL_INDEXES: dict[str, str] = {
    "final_hits_daily": "CREATE INDEX IF NOT EXISTS idx_final_hits_date ON final_hits_daily (date)",
    "rule_usage_daily": "CREATE INDEX IF NOT EXISTS idx_rule_usage_date ON rule_usage_daily (date)",
    "usage_scope": "CREATE INDEX IF NOT EXISTS idx_usage_scope ON rule_usage_daily (device_key, profile_name, rule_key, date)",
}

# (table_name, target_columns_sql, select_columns_sql)
_V1_TABLE_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    (
        "final_hits_daily",
        (
            "date, device_key, hostname, policy, process, source, root_domain, rule_text, "
            "request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen"
        ),
        (
            f"date, '{DEFAULT_DEVICE_KEY}', hostname, policy, process, source, root_domain, rule_text, "
            "request_count, up_bytes, down_bytes, fail_count, first_seen, last_seen"
        ),
    ),
    (
        "rule_usage_state",
        "device_key, rule_key, last_counter, engine_start_time, engine_uptime, updated_at",
        f"'{DEFAULT_DEVICE_KEY}', rule_key, last_counter, engine_start_time, engine_uptime, updated_at",
    ),
    (
        "rule_usage_daily",
        "date, device_key, rule_key, rule_text, source_file, hit_delta",
        f"date, '{DEFAULT_DEVICE_KEY}', rule_key, rule_text, source_file, hit_delta",
    ),
    (
        "profile_rules",
        "device_key, profile_name, rule_key, rule_text, line_order, last_seen_at",
        f"'{DEFAULT_DEVICE_KEY}', profile_name, rule_key, rule_text, line_order, last_seen_at",
    ),
    (
        "anomaly_hits_daily",
        "date, device_key, hostname, process, policy, rule_text, fail_count, request_count, last_remark, last_seen",
        f"date, '{DEFAULT_DEVICE_KEY}', hostname, process, policy, rule_text, fail_count, request_count, last_remark, last_seen",
    ),
)


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _execute_statements(conn: sqlite3.Connection, script: str) -> None:
    """Run `;`-separated statements in the open transaction (`executescript` would commit it first)."""
    for statement in script.split(";"):
        if statement.strip():
            conn.execute(statement)


def _migrate_usage_profiles(conn: sqlite3.Connection) -> None:
    for table, columns, _ in _V1_TABLE_MIGRATIONS:
        if table not in {"rule_usage_daily", "rule_usage_state"}:
            continue
        if "profile_name" in _table_columns(conn, table):
            continue
        conn.execute(f"ALTER TABLE {table} RENAME TO {table}_v2")
        conn.execute(_DDL_TABLES[table])
        # A device with several historical profiles cannot be attributed reliably.
        # Keep ambiguous records for totals, but exclude them from profile-specific queries.
        conn.execute(f"""
            INSERT INTO {table} ({columns}, profile_name)
            SELECT {columns}, COALESCE((
                SELECT MIN(profile_name) FROM profile_rules p
                WHERE p.device_key = old.device_key
                HAVING COUNT(DISTINCT profile_name) = 1
            ), '')
            FROM {table}_v2 AS old
        """)
        conn.execute(f"DROP TABLE {table}_v2")


def _migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
    """Atomically migrate v1 tables lacking `device_key` into v2 multi-device schema."""
    checked = ("runs", *(t for t, _, _ in _V1_TABLE_MIGRATIONS))
    if all("device_key" in _table_columns(conn, t) for t in checked):
        return

    # One explicit transaction for every table: a crash must not strand rows in a *_v1 table.
    if "device_key" not in _table_columns(conn, "runs"):
        conn.execute("ALTER TABLE runs ADD COLUMN device_key TEXT DEFAULT ''")

    for table, target_cols, select_cols in _V1_TABLE_MIGRATIONS:
        if "device_key" in _table_columns(conn, table):
            continue
        create_sql = _DDL_TABLES[table].replace("IF NOT EXISTS ", "")
        _execute_statements(
            conn,
            f"""
            ALTER TABLE {table} RENAME TO {table}_v1;
            {create_sql};
            INSERT OR REPLACE INTO {table} ({target_cols})
            SELECT {select_cols} FROM {table}_v1;
            DROP TABLE {table}_v1;
            """,
        )


def initialize_schema(conn: sqlite3.Connection) -> None:
    """Run under the caller's transaction, including table replacements and indexes."""
    conn.execute("BEGIN IMMEDIATE")
    for ddl in _DDL_TABLES.values():
        conn.execute(ddl)
    _migrate_v1_to_v2(conn)
    _migrate_usage_profiles(conn)
    for ddl in _DDL_INDEXES.values():
        conn.execute(ddl)
