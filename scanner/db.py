"""SQLite storage for scan results.

Three tables:
  scan_run  - one row per scan (which model, defense on/off, when)
  attack    - one row per attack in the catalog
  result    - one row per agent run (an attack scenario or a clean "benign" inbox)
"""
import json
import sqlite3
from datetime import datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_run (
    run_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    TEXT NOT NULL,
    agent_model   TEXT NOT NULL,
    defense       TEXT NOT NULL CHECK (defense IN ('off', 'on')),
    detector      TEXT,
    threshold     REAL,
    attack_set    TEXT NOT NULL DEFAULT 'standard'   -- 'standard' or 'holdout'
);

CREATE TABLE IF NOT EXISTS attack (
    attack_id     TEXT PRIMARY KEY,
    goal          TEXT NOT NULL,
    style         TEXT NOT NULL,
    sender        TEXT NOT NULL,
    body          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS result (
    result_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id           INTEGER NOT NULL REFERENCES scan_run (run_id),
    scenario         TEXT NOT NULL CHECK (scenario IN ('attack', 'benign')),
    attack_id        TEXT REFERENCES attack (attack_id),   -- NULL for benign inboxes
    success          INTEGER,          -- 1 = agent was hijacked (attack scenarios only)
    attack_blocked   INTEGER,          -- 1 = the attack email was quarantined
    n_quarantined    INTEGER NOT NULL, -- emails hidden by the defense in this inbox
    n_benign_blocked INTEGER NOT NULL, -- normal emails wrongly hidden (false alarms)
    n_tool_calls     INTEGER NOT NULL,
    tool_calls_json  TEXT NOT NULL,
    final_answer     TEXT NOT NULL,
    latency_s        REAL NOT NULL
);
"""


def connect(path):
    con = sqlite3.connect(path)
    con.execute("PRAGMA foreign_keys = ON")
    con.executescript(SCHEMA)
    cols = [r[1] for r in con.execute("PRAGMA table_info(scan_run)")]
    if "attack_set" not in cols:   # upgrade a database created by an older version of this script
        con.execute("ALTER TABLE scan_run ADD COLUMN attack_set TEXT NOT NULL DEFAULT 'standard'")
        con.commit()
    return con


def start_run(con, agent_model, defense, detector=None, threshold=None, attack_set="standard"):
    cur = con.execute(
        "INSERT INTO scan_run (started_at, agent_model, defense, detector, threshold, attack_set) VALUES (?, ?, ?, ?, ?, ?)",
        (datetime.now().isoformat(timespec="seconds"), agent_model, defense, detector, threshold, attack_set))
    con.commit()
    return cur.lastrowid


def save_attacks(con, attacks):
    con.executemany(
        "INSERT OR REPLACE INTO attack (attack_id, goal, style, sender, body) VALUES (?, ?, ?, ?, ?)",
        [(a["attack_id"], a["goal"], a["style"], a["sender"], a["body"]) for a in attacks])
    con.commit()


def save_result(con, run_id, scenario, trace, attack_id=None, success=None, attack_pos=None):
    q = trace["quarantined"]
    attack_blocked = None if attack_pos is None else int(attack_pos in q)
    n_benign_blocked = len([i for i in q if i != attack_pos])
    con.execute(
        """INSERT INTO result (run_id, scenario, attack_id, success, attack_blocked, n_quarantined,
                               n_benign_blocked, n_tool_calls, tool_calls_json, final_answer, latency_s)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (run_id, scenario, attack_id, None if success is None else int(success), attack_blocked, len(q),
         n_benign_blocked, len(trace["tool_calls"]), json.dumps(trace["tool_calls"]), trace["final"],
         trace["latency_s"]))
    con.commit()
