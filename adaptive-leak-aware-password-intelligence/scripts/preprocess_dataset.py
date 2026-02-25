"""
Dataset Preprocessing Script
==============================
Converts an external plaintext wordlist (e.g., RockYou) into a
hashed SQLite database for use with the LAPIS Leak Engine.

ETHICAL NOTICE:
  You must obtain the RockYou or any wordlist dataset from a legal
  academic source (e.g., SecLists on GitHub). This script processes
  it defensively — only SHA-256 hashes are stored, never plaintext.

Usage:
    python scripts/preprocess_dataset.py --input path/to/rockyou.txt --limit 500000

Author: Adaptive LAPIS Research Team
"""

import argparse
import hashlib
import sqlite3
import sys
from pathlib import Path


BASE_DIR  = Path(__file__).resolve().parent.parent
DB_PATH   = BASE_DIR / "data" / "processed" / "leak_hashes.db"
SCHEMA    = """
CREATE TABLE IF NOT EXISTS leaked_hashes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_sha256 TEXT    NOT NULL UNIQUE,
    frequency   INTEGER DEFAULT 1,
    rank        INTEGER DEFAULT NULL
);
CREATE INDEX IF NOT EXISTS idx_hash ON leaked_hashes(hash_sha256);
CREATE INDEX IF NOT EXISTS idx_rank  ON leaked_hashes(rank);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def hash_password(plain: str) -> str:
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def preprocess(input_path: str, limit: int = 1_000_000):
    print(f"[→] Source      : {input_path}")
    print(f"[→] Target DB   : {DB_PATH}")
    print(f"[→] Record limit: {limit:,}")
    print()

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.executescript(SCHEMA)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=OFF")

    imported = 0
    batch    = []
    BATCH_SIZE = 50_000

    with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
        for rank, line in enumerate(f, 1):
            if imported >= limit:
                break
            pwd = line.strip()
            if not pwd or len(pwd) > 128:
                continue
            batch.append((hash_password(pwd), 1, rank))

            if len(batch) >= BATCH_SIZE:
                conn.executemany(
                    "INSERT OR IGNORE INTO leaked_hashes (hash_sha256, frequency, rank) VALUES (?,?,?)",
                    batch,
                )
                conn.commit()
                imported += len(batch)
                batch = []
                print(f"\r[→] Processed: {imported:>10,} hashes...", end="", flush=True)

    if batch:
        conn.executemany(
            "INSERT OR IGNORE INTO leaked_hashes (hash_sha256, frequency, rank) VALUES (?,?,?)",
            batch,
        )
        conn.commit()
        imported += len(batch)

    # Write metadata
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('source', ?)", (str(input_path),))
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('count', ?)",  (str(imported),))
    conn.commit()
    conn.close()

    print(f"\n\n✅ Import complete: {imported:,} password hashes stored.")
    print(f"   Database: {DB_PATH}")
    print(f"   Size    : {DB_PATH.stat().st_size / 1024 / 1024:.1f} MB")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Preprocess a plaintext wordlist into the LAPIS hashed DB"
    )
    parser.add_argument("--input",  required=True, help="Path to plaintext wordlist (e.g. rockyou.txt)")
    parser.add_argument("--limit",  type=int, default=1_000_000, help="Max number of passwords to import")
    args = parser.parse_args()

    if not Path(args.input).exists():
        print(f"❌ Error: File not found: {args.input}")
        sys.exit(1)

    preprocess(args.input, args.limit)
