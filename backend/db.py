# -*- coding: utf-8 -*-
from __future__ import annotations
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(os.environ.get("MALFRAME_DATA") or "/data")
DB_PATH = DATA / "malframe.sqlite3"

SCHEMA = """

CREATE TABLE IF NOT EXISTS sample_inbound(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sample_tag TEXT NOT NULL,
  blob_kind TEXT NOT NULL,
  size_bytes REAL NOT NULL,
  fixture_path TEXT,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS frame_parse(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  frame_no TEXT NOT NULL,
  sample_tag TEXT NOT NULL,
  magic_hex TEXT NOT NULL,
  payload_len REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS inflate_job(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_no TEXT NOT NULL,
  frame_no TEXT NOT NULL,
  algo TEXT NOT NULL,
  ratio REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS archive_expand(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  arc_no TEXT NOT NULL,
  job_no TEXT NOT NULL,
  inner_count REAL NOT NULL,
  depth REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS checksum_verify(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chk_no TEXT NOT NULL,
  arc_no TEXT NOT NULL,
  algo TEXT NOT NULL,
  expect_hex TEXT NOT NULL,
  got_hex TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS fight_report(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rpt_no TEXT NOT NULL,
  chk_no TEXT NOT NULL,
  score REAL NOT NULL,
  verdict TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS release_sign(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rel_no TEXT NOT NULL,
  rpt_no TEXT NOT NULL,
  signer TEXT NOT NULL,
  seal TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  table_name TEXT, row_id INTEGER, action TEXT, detail TEXT, actor TEXT, created_at TEXT
);

-- ARC-OOB 越界锁证据登记：一档一行，记录内层偏移越过包界的结构化判定。
CREATE TABLE IF NOT EXISTS arc_oob_evidence(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  arc_no TEXT NOT NULL UNIQUE,
  verdict TEXT NOT NULL,
  reason TEXT NOT NULL,
  packet_len REAL,
  inner_off REAL,
  inner_len REAL,
  end_off REAL,
  packet_hex TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_chk_arc ON checksum_verify(arc_no);
CREATE INDEX IF NOT EXISTS idx_chk_no ON checksum_verify(chk_no);
CREATE INDEX IF NOT EXISTS idx_rpt_chk ON fight_report(chk_no);
CREATE INDEX IF NOT EXISTS idx_arc_no ON archive_expand(arc_no);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    DATA.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=8.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=8000")
    return conn


@contextmanager
def write_tx():
    """立即写事务：双席并发抢落库时由 SQLite 写锁串行化，配合业务幂等收敛为单行。"""
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def ensure_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        conn.commit()
    # 业务单号唯一约束是抢核验双写的最后一道闸；若历史污染库已存在重复单号，
    # 不阻断启动——重复由对账门检出，新写入路径仍由 BEGIN IMMEDIATE + 幂等收敛。
    try:
        with connect() as conn:
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_checksum_chk_no ON checksum_verify(chk_no)")
            conn.commit()
    except sqlite3.Error:
        pass


def audit(table: str, row_id: int, action: str, detail: str, actor: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
            (table, row_id, action, detail, actor, now_iso()),
        )
        conn.commit()
