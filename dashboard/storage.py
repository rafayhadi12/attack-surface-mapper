"""
Attack Surface Mapper - Storage Layer
------------------------------------------
Saves each recon scan result to a shared SQLite database so the
dashboard can show scan history and results without re-running scans.
"""

import sqlite3
import os
import json
import threading

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mapper.db")
DB_PATH = os.path.abspath(DB_PATH)

_lock = threading.Lock()


def _get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _lock:
        conn = _get_connection()
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                total_subdomains INTEGER,
                total_live INTEGER,
                result_json TEXT NOT NULL
            )
        """)
        conn.commit()
        conn.close()


def save_scan(recon_result: dict):
    init_db()
    with _lock:
        conn = _get_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO scans (target, scanned_at, total_subdomains, total_live, result_json)
            VALUES (?, ?, ?, ?, ?)
        """, (
            recon_result["target"],
            recon_result["scanned_at"],
            recon_result.get("total_subdomains_found", 0),
            len(recon_result.get("live_hosts", [])),
            json.dumps(recon_result)
        ))
        conn.commit()
        scan_id = cur.lastrowid
        conn.close()
    return scan_id


def get_scan_history(limit: int = 50):
    init_db()
    conn = _get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT id, target, scanned_at, total_subdomains, total_live
        FROM scans ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_scan_detail(scan_id: int):
    init_db()
    conn = _get_connection()
    cur = conn.cursor()
    cur.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,))
    row = cur.fetchone()
    conn.close()
    if row:
        return json.loads(row["result_json"])
    return None
