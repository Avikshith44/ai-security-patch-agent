"""Commit-bound cache management and token budget enforcement."""

import hashlib
import json
from datetime import datetime, timedelta
from typing import Any, Dict, Optional
from guardian.persistence.database import DatabaseManager


class CacheAndBudgetManager:
    """Guarantees safe caching bound to repository commit SHAs and tracks LLM token budgets.

    Prevents cache reuse across incompatible repository states.
    """

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager or DatabaseManager()

    def get_cached_scan(self, repo_id: str, head_commit_sha: str) -> Optional[Dict[str, Any]]:
        """Retrieves scan results ONLY if head commit SHA matches exactly."""
        cache_key = f"scan:{repo_id}:{head_commit_sha}"
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT data_json, expires_at FROM cache_records WHERE cache_key = ? AND repo_sha = ?;",
                (cache_key, head_commit_sha),
            )
            row = cursor.fetchone()
            if row:
                now_str = datetime.utcnow().isoformat()
                if row["expires_at"] > now_str:
                    return json.loads(row["data_json"])
        return None

    def store_cached_scan(
        self,
        repo_id: str,
        head_commit_sha: str,
        scan_data: Dict[str, Any],
        ttl_hours: int = 12,
    ):
        """Stores scan results keyed strictly by repo_id and commit SHA."""
        cache_key = f"scan:{repo_id}:{head_commit_sha}"
        now = datetime.utcnow()
        expires = (now + timedelta(hours=ttl_hours)).isoformat()
        now_str = now.isoformat()
        data_str = json.dumps(scan_data, default=str)

        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO cache_records (cache_key, repo_sha, data_json, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (cache_key, head_commit_sha, data_str, now_str, expires),
            )
            conn.commit()

    def check_and_update_budget(
        self,
        run_id: str,
        model_name: str,
        tokens_consumed: int,
        budget_limit: int = 200000,
    ) -> bool:
        """Tracks token consumption for a run and enforces the ceiling."""
        now_str = datetime.utcnow().isoformat()
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT tokens_consumed FROM token_budgets WHERE run_id = ?;",
                (run_id,),
            )
            row = cursor.fetchone()
            current_total = row["tokens_consumed"] if row else 0
            new_total = current_total + tokens_consumed

            if new_total > budget_limit:
                return False  # Budget exceeded

            conn.execute(
                """
                INSERT OR REPLACE INTO token_budgets (budget_id, run_id, model_name, tokens_consumed, budget_limit, timestamp)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (f"budget-{run_id}", run_id, model_name, new_total, budget_limit, now_str),
            )
            conn.commit()
            return True
