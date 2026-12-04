import os
import json
import uuid
import sqlite3
import datetime
from typing import Dict, List, Optional, Any

try:
    from pymongo import MongoClient
    PYMONGO_AVAILABLE = True
except ImportError:
    PYMONGO_AVAILABLE = False


class ScanStorage:
    """
    Unified storage manager supporting MongoDB with automatic SQLite fallback.
    Ensures SecureScan-AI works seamlessly both in production clusters and local developer setups.
    """

    def __init__(self, mongo_uri: Optional[str] = None, db_name: str = "securescan"):
        self.db_name = db_name
        self.mongo_client = None
        self.mongo_db = None
        self.use_mongo = False

        # SQLite database path
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        db_dir = os.path.join(base_dir, "database")
        os.makedirs(db_dir, exist_ok=True)
        self.sqlite_path = os.path.join(db_dir, "securescan.db")

        # Try MongoDB connection if URI provided
        if PYMONGO_AVAILABLE and mongo_uri and not mongo_uri.startswith("your_"):
            try:
                self.mongo_client = MongoClient(mongo_uri, serverSelectionTimeoutMS=2000)
                # Verify connection
                self.mongo_client.admin.command('ping')
                self.mongo_db = self.mongo_client[self.db_name]
                self.use_mongo = True
                print(f"[+] Connected to MongoDB: {self.db_name}")
            except Exception as e:
                print(f"[!] MongoDB unavailable ({e}). Using local SQLite storage at {self.sqlite_path}")
                self.use_mongo = False
        else:
            self.use_mongo = False

        if not self.use_mongo:
            self._init_sqlite()

    def _init_sqlite(self):
        """Initialize local SQLite database table if needed."""
        try:
            with sqlite3.connect(self.sqlite_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS scans (
                        id TEXT PRIMARY KEY,
                        ticket_id TEXT,
                        title TEXT,
                        created_at TEXT,
                        risk_score INTEGER,
                        severity_counts TEXT,
                        report_data TEXT
                    )
                """)
                conn.commit()
        except Exception as e:
            print(f"[!] Error initializing SQLite database: {e}")

    def save_scan(self, scan_data: Dict[str, Any]) -> str:
        """Persist a security scan result."""
        scan_id = scan_data.get("id") or f"SCAN-{int(datetime.datetime.now().timestamp())}-{uuid.uuid4().hex[:6].upper()}"
        scan_data["id"] = scan_id
        if "created_at" not in scan_data:
            scan_data["created_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()

        if self.use_mongo:
            try:
                self.mongo_db.scans.update_one({"id": scan_id}, {"$set": scan_data}, upsert=True)
                return scan_id
            except Exception as e:
                print(f"[!] Failed saving to MongoDB: {e}. Falling back to SQLite.")

        # SQLite fallback
        try:
            with sqlite3.connect(self.sqlite_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT OR REPLACE INTO scans (id, ticket_id, title, created_at, risk_score, severity_counts, report_data)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    scan_id,
                    scan_data.get("ticket_id", "N/A"),
                    scan_data.get("title", "Security Scan"),
                    scan_data.get("created_at"),
                    scan_data.get("risk_score", 0),
                    json.dumps(scan_data.get("severity_counts", {})),
                    json.dumps(scan_data)
                ))
                conn.commit()
        except Exception as e:
            print(f"[!] Error saving scan to SQLite: {e}")

        return scan_id

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a specific scan by ID."""
        if self.use_mongo:
            try:
                record = self.mongo_db.scans.find_one({"id": scan_id}, {"_id": 0})
                if record:
                    return record
            except Exception as e:
                print(f"[!] Error reading from MongoDB: {e}")

        try:
            with sqlite3.connect(self.sqlite_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT report_data FROM scans WHERE id = ?", (scan_id,))
                row = cursor.fetchone()
                if row and row["report_data"]:
                    return json.loads(row["report_data"])
        except Exception as e:
            print(f"[!] Error reading scan from SQLite: {e}")

        return None

    def list_scans(self, limit: int = 50, query: Optional[str] = None) -> List[Dict[str, Any]]:
        """List past security scans summary, optionally filtered by ticket ID or title."""
        results = []
        clean_q = (query or "").strip()
        if self.use_mongo:
            try:
                mongo_filter: Dict[str, Any] = {}
                if clean_q:
                    import re
                    pattern = {"$regex": re.escape(clean_q), "$options": "i"}
                    mongo_filter = {"$or": [{"ticket_id": pattern}, {"title": pattern}, {"id": pattern}]}
                cursor = self.mongo_db.scans.find(
                    mongo_filter,
                    {"_id": 0, "id": 1, "ticket_id": 1, "title": 1, "created_at": 1, "risk_score": 1, "verdict": 1, "severity_counts": 1}
                ).sort("created_at", -1).limit(limit)
                return list(cursor)
            except Exception as e:
                print(f"[!] Error querying MongoDB: {e}")

        try:
            with sqlite3.connect(self.sqlite_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                if clean_q:
                    like_q = f"%{clean_q}%"
                    cursor.execute("""
                        SELECT id, ticket_id, title, created_at, risk_score, severity_counts, report_data
                        FROM scans
                        WHERE id LIKE ? OR ticket_id LIKE ? OR title LIKE ?
                        ORDER BY created_at DESC LIMIT ?
                    """, (like_q, like_q, like_q, limit))
                else:
                    cursor.execute("""
                        SELECT id, ticket_id, title, created_at, risk_score, severity_counts, report_data
                        FROM scans ORDER BY created_at DESC LIMIT ?
                    """, (limit,))
                rows = cursor.fetchall()
                for r in rows:
                    verdict = None
                    if r["report_data"]:
                        try:
                            verdict = json.loads(r["report_data"]).get("verdict")
                        except Exception:
                            verdict = None
                    results.append({
                        "id": r["id"],
                        "ticket_id": r["ticket_id"],
                        "title": r["title"],
                        "created_at": r["created_at"],
                        "risk_score": r["risk_score"],
                        "verdict": verdict,
                        "severity_counts": json.loads(r["severity_counts"] or "{}")
                    })
        except Exception as e:
            print(f"[!] Error querying SQLite: {e}")

        return results

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a stored scan record by ID."""
        deleted = False
        if self.use_mongo:
            try:
                res = self.mongo_db.scans.delete_one({"id": scan_id})
                if res.deleted_count > 0:
                    deleted = True
            except Exception as e:
                print(f"[!] Error deleting from MongoDB: {e}")

        try:
            with sqlite3.connect(self.sqlite_path) as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
                conn.commit()
                if cursor.rowcount > 0:
                    deleted = True
        except Exception as e:
            print(f"[!] Error deleting scan from SQLite: {e}")

        return deleted
