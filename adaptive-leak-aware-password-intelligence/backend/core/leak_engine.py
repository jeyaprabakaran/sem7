"""
Leak Intelligence Engine
=========================
Manages the SQLite-backed hashed password database for leak detection.

Design:
  - Passwords are stored ONLY as SHA-256 hashes — never in plaintext.
  - Frequency/rank data can optionally be stored alongside so we can
    penalise highly-prevalent passwords more than obscure ones.
  - In-memory Bloom Filter provides O(1) probabilistic pre-screening
    before hitting the DB, keeping latency < 1 ms.
  - An empty 'mock' database is provided for development/demo purposes.
    Replace with hashed RockYou data in production.

ETHICAL NOTICE:
  This module is purely defensive. No plaintext passwords are stored,
  distributed, or processed beyond a one-way hash comparison.
  The RockYou dataset is referenced only for research context; users
  must source, hash, and import it themselves according to local laws.

Author: Adaptive LAPIS Research Team
"""

import hashlib
import sqlite3
import os
import math
import struct
import random
from pathlib import Path
from typing import Optional, Tuple


# ─────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_PATH  = BASE_DIR / "data" / "processed" / "leak_hashes.db"


# ─────────────────────────────────────────────
# Bloom Filter (in-memory pre-screen)
# ─────────────────────────────────────────────

class BloomFilter:
    """
    A simple Bloom filter for fast probabilistic membership testing.

    Parameters
    ----------
    capacity  : expected number of elements
    fp_rate   : desired false-positive rate (0 < fp_rate < 1)
    """

    def __init__(self, capacity: int = 1_000_000, fp_rate: float = 0.001):
        self.capacity = capacity
        self.fp_rate  = fp_rate
        self.size     = self._optimal_size(capacity, fp_rate)
        self.hash_count = self._optimal_hash_count(self.size, capacity)
        self.bit_array  = bytearray(math.ceil(self.size / 8))

    @staticmethod
    def _optimal_size(n: int, p: float) -> int:
        return int(-(n * math.log(p)) / (math.log(2) ** 2))

    @staticmethod
    def _optimal_hash_count(m: int, n: int) -> int:
        return int((m / n) * math.log(2))

    def _hashes(self, item: str):
        """Generate k hash positions for item."""
        encoded = item.encode("utf-8")
        for seed in range(self.hash_count):
            h = hashlib.sha256(struct.pack(">I", seed) + encoded).digest()
            position = int.from_bytes(h[:4], "big") % self.size
            yield position

    def add(self, item: str):
        for pos in self._hashes(item):
            self.bit_array[pos // 8] |= (1 << (pos % 8))

    def __contains__(self, item: str) -> bool:
        return all(
            (self.bit_array[pos // 8] >> (pos % 8)) & 1
            for pos in self._hashes(item)
        )


# ─────────────────────────────────────────────
# Database Initialisation
# ─────────────────────────────────────────────

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS leaked_hashes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_sha256 TEXT    NOT NULL UNIQUE,
    frequency   INTEGER DEFAULT 1,    -- how often seen in datasets
    rank        INTEGER DEFAULT NULL  -- rank in dataset (1 = most common)
);

CREATE INDEX IF NOT EXISTS idx_hash ON leaked_hashes(hash_sha256);
CREATE INDEX IF NOT EXISTS idx_rank ON leaked_hashes(rank);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

# Well-known commonly leaked passwords for demo (stored as hashes only)
DEMO_COMMON_PASSWORDS = [
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "welcome", "monkey", "1234567890", "iloveyou",
    "abc123", "dragon", "master", "sunshine", "princess",
    "football", "shadow", "superman", "michael", "password1",
    "123456789", "1234567", "qwerty123", "trustno1", "batman",
    "login", "hello", "charlie", "donald", "password2",
    "qwertyuiop", "cheese", "123123", "passw0rd", "starwars",
    "1q2w3e4r", "zxcvbnm", "654321", "121212", "111111",
    "1234", "12345", "1234567", "12345678", "000000",
    "test", "user", "root", "admin123", "administrator",
]


def hash_password(plain: str) -> str:
    """Return SHA-256 hex digest of a plaintext password."""
    return hashlib.sha256(plain.encode("utf-8")).digest().hex()


def init_database(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """
    Initialise the SQLite database with schema and demo data.
    Safe to call multiple times (idempotent).
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.executescript(SCHEMA_SQL)

    # Check if demo data already populated
    cur = conn.execute("SELECT COUNT(*) FROM leaked_hashes")
    if cur.fetchone()[0] == 0:
        _populate_demo_data(conn)

    conn.commit()
    return conn


def _populate_demo_data(conn: sqlite3.Connection):
    """Insert hashed versions of demo passwords (no plaintext stored)."""
    rows = [
        (hash_password(p), 999_999 - i * 10_000, i + 1)
        for i, p in enumerate(DEMO_COMMON_PASSWORDS)
    ]
    conn.executemany(
        "INSERT OR IGNORE INTO leaked_hashes (hash_sha256, frequency, rank) VALUES (?, ?, ?)",
        rows,
    )
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('source', 'demo_common_passwords')")
    conn.execute(f"INSERT OR REPLACE INTO meta VALUES ('count', '{len(rows)}')")


# ─────────────────────────────────────────────
# Leak Engine Class
# ─────────────────────────────────────────────

class LeakEngine:
    """
    Main interface for leak detection.

    Workflow:
      check(password) →
        1. Hash the password (SHA-256)
        2. Quick Bloom-filter check (O(1))
        3. If positive, confirm in SQLite (eliminates false positives)
        4. Return LeakResult
    """

    def __init__(self, db_path: Path = DB_PATH):
        self.conn   = init_database(db_path)
        self.bloom  = BloomFilter(capacity=2_000_000, fp_rate=0.001)
        self._load_bloom()

    def _load_bloom(self):
        """Populate Bloom filter from DB hashes at startup."""
        cur = self.conn.execute("SELECT hash_sha256 FROM leaked_hashes")
        count = 0
        for row in cur:
            self.bloom.add(row["hash_sha256"])
            count += 1
        print(f"[LeakEngine] Bloom filter loaded with {count:,} hashes.")

    def check(self, password: str) -> dict:
        """
        Check if a password appears in the leaked dataset.

        Returns
        -------
        dict with keys:
          is_leaked     : bool
          hash          : sha256 hex string
          frequency     : int or None
          rank          : int or None
          risk_boost    : float  (added to overall risk score)
          message       : human-readable status
        """
        pw_hash = hash_password(password)

        # ── Stage 1: Bloom filter pre-screen ──────────────
        if pw_hash not in self.bloom:
            return self._not_found(pw_hash)

        # ── Stage 2: Exact DB lookup (eliminates false positives) ──
        cur = self.conn.execute(
            "SELECT frequency, rank FROM leaked_hashes WHERE hash_sha256 = ?",
            (pw_hash,)
        )
        row = cur.fetchone()

        if row is None:
            # Bloom false-positive
            return self._not_found(pw_hash)

        freq = row["frequency"]
        rank = row["rank"]
        return self._found(pw_hash, freq, rank)

    def _not_found(self, pw_hash: str) -> dict:
        return {
            "is_leaked":  False,
            "hash":       pw_hash,
            "frequency":  None,
            "rank":       None,
            "risk_boost": 0.0,
            "message":    "Password not found in known leaked datasets.",
        }

    def _found(self, pw_hash: str, freq: int, rank: Optional[int]) -> dict:
        # Risk boost: rank 1 (most common) → 50 pts, rank 50 → 5 pts
        if rank and rank <= 10:
            risk_boost = 50.0
        elif rank and rank <= 25:
            risk_boost = 35.0
        elif rank and rank <= 50:
            risk_boost = 25.0
        else:
            risk_boost = 15.0

        rank_str = f"#{rank:,}" if rank else "unknown rank"
        return {
            "is_leaked":  True,
            "hash":       pw_hash,
            "frequency":  freq,
            "rank":       rank,
            "risk_boost": risk_boost,
            "message":    (
                f"⚠ PASSWORD FOUND IN LEAKED DATASET — {rank_str} most common. "
                f"Seen approximately {freq:,} times. DO NOT USE THIS PASSWORD."
            ),
        }

    def import_from_file(self, filepath: str, limit: int = 1_000_000):
        """
        Import hashed entries from a plaintext wordlist file.
        Each line is hashed (SHA-256) before storage. Plaintext is never persisted.

        Usage (after sourcing RockYou legally):
            engine.import_from_file("rockyou.txt", limit=500_000)
        """
        imported = 0
        batch    = []

        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for rank, line in enumerate(f, 1):
                if imported >= limit:
                    break
                pwd = line.strip()
                if not pwd:
                    continue
                pw_hash = hash_password(pwd)
                batch.append((pw_hash, 1, rank))

                if len(batch) >= 10_000:
                    self._insert_batch(batch)
                    imported += len(batch)
                    batch = []
                    print(f"\r[Import] {imported:,} hashes processed...", end="")

        if batch:
            self._insert_batch(batch)
            imported += len(batch)

        self.conn.commit()
        self._load_bloom()  # reload bloom filter
        print(f"\n[Import] Done — {imported:,} password hashes imported.")
        return imported

    def _insert_batch(self, batch: list):
        self.conn.executemany(
            "INSERT OR IGNORE INTO leaked_hashes (hash_sha256, frequency, rank) VALUES (?,?,?)",
            batch,
        )
        self.conn.commit()

    def stats(self) -> dict:
        cur = self.conn.execute("SELECT COUNT(*) as cnt FROM leaked_hashes")
        count = cur.fetchone()["cnt"]
        cur2  = self.conn.execute("SELECT value FROM meta WHERE key='source'")
        src   = cur2.fetchone()
        return {
            "total_hashes": count,
            "source": src["value"] if src else "unknown",
            "bloom_size_bits": self.bloom.size,
            "bloom_hash_count": self.bloom.hash_count,
        }


# ─────────────────────────────────────────────
# Singleton accessor
# ─────────────────────────────────────────────

_engine_instance: Optional[LeakEngine] = None

def get_engine() -> LeakEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = LeakEngine()
    return _engine_instance


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    engine = LeakEngine()
    print(f"\nDB Stats: {engine.stats()}\n")

    test_passwords = [
        "password",       # should be found
        "123456",         # should be found
        "Tr0ub4dor&3!",   # should NOT be found
        "X#9kP!mZq@7wL",  # should NOT be found
        "admin",          # should be found
        "qwerty",         # should be found
    ]

    for pwd in test_passwords:
        result = engine.check(pwd)
        status = "🔴 LEAKED" if result["is_leaked"] else "🟢 CLEAN"
        print(f"[{status}] {pwd:20s} | Risk Boost: +{result['risk_boost']:.0f}")
        if result["is_leaked"]:
            print(f"           {result['message']}")
