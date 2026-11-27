#!/usr/bin/env python3
"""Database backup utility using SQLite online backup API."""

import argparse
import datetime
import os
import sqlite3
import sys
from pathlib import Path


def backup_database(source_db: str, backup_dir: str) -> Path:
    src_path = Path(source_db).resolve()
    if not src_path.exists():
        raise FileNotFoundError(f"Source database not found: {source_db}")

    out_dir = Path(backup_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    dest_path = out_dir / f"guardian_backup_{timestamp}.db"

    print(f"Starting backup from {src_path} to {dest_path}...")
    src_conn = sqlite3.connect(str(src_path))
    dest_conn = sqlite3.connect(str(dest_path))

    with dest_conn:
        src_conn.backup(dest_conn, pages=100)

    src_conn.close()
    dest_conn.close()

    print(f"Backup successfully completed: {dest_path} ({dest_path.stat().st_size} bytes)")
    return dest_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Backup Guardian SQLite database")
    parser.add_argument("--source", default=os.getenv("GUARDIAN_DB_PATH", "guardian.db"))
    parser.add_argument("--dest", default="backups")
    args = parser.parse_args()

    try:
        backup_database(args.source, args.dest)
    except Exception as e:
        print(f"Backup failed: {e}", file=sys.stderr)
        sys.exit(1)
