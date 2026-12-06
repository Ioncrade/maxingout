"""Populate the microblog SQLite database with repeatable load-test data."""

import argparse
import random
import sqlite3
import time
from itertools import islice
from pathlib import Path

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher


ROOT = Path(__file__).resolve().parent
TABLES = ("users", "posts", "follows", "likes")
BATCH_SIZE = 5_000
DAY_MS = 86_400_000


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def nonnegative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be at least 0")
    return number


def insert_batches(db: sqlite3.Connection, sql: str, rows) -> None:
    iterator = iter(rows)
    while batch := list(islice(iterator, BATCH_SIZE)):
        db.executemany(sql, batch)


def row_counts(db: sqlite3.Connection) -> dict[str, int]:
    return {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in TABLES}


def seed(db: sqlite3.Connection, args: argparse.Namespace) -> None:
    expected = dict(zip(TABLES, (args.users, args.posts, args.follows, args.likes)))
    existing_tables = {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'"
    )}
    if not existing_tables:
        db.executescript((ROOT / "schema.sql").read_text())
    elif not set(TABLES).issubset(existing_tables):
        raise ValueError("database has an incomplete or unrelated schema")

    counts = row_counts(db)
    if counts == expected:
        print(f"Already seeded: {counts}")
        return
    if any(counts.values()):
        raise ValueError(f"database contains rows {counts}; use an empty database")

    if args.follows > args.users * (args.users - 1):
        raise ValueError("more follows requested than unique non-self user pairs")
    if args.likes > args.users * args.posts:
        raise ValueError("more likes requested than unique user/post pairs")
    if len(f"loaduser{args.users:05d}") > 30:
        raise ValueError("user IDs would make usernames longer than 30 characters")

    rng = random.Random(args.seed)
    start_ms = int(time.time() * 1000) - 30 * DAY_MS
    hash_password = PasswordHash((Argon2Hasher(
        time_cost=2, memory_cost=65536, parallelism=4
    ),))
    shared_hash = hash_password.hash(args.password)

    def users():
        for user_id in range(1, args.users + 1):
            yield user_id, f"loaduser{user_id:05d}", shared_hash, start_ms - DAY_MS

    def posts():
        for post_id in range(1, args.posts + 1):
            author_id = (post_id - 1) % args.users + 1
            created_at = start_ms + post_id * 30 * DAY_MS // args.posts
            content = f"Load test post {post_id} from loaduser{author_id:05d}"
            yield post_id, author_id, content, created_at

    def follows():
        per_user, remainder = divmod(args.follows, args.users)
        for follower_id in range(1, args.users + 1):
            count = per_user + (follower_id <= remainder)
            for offset in rng.sample(range(1, args.users), count):
                followee_id = (follower_id - 1 + offset) % args.users + 1
                yield follower_id, followee_id, start_ms

    def likes():
        per_user, remainder = divmod(args.likes, args.users)
        for user_id in range(1, args.users + 1):
            count = per_user + (user_id <= remainder)
            for post_id in rng.sample(range(1, args.posts + 1), count):
                yield user_id, post_id, start_ms + 30 * DAY_MS

    with db:
        print("Inserting users...", flush=True)
        insert_batches(db, "INSERT INTO users VALUES (?, ?, ?, ?)", users())
        print("Inserting posts...", flush=True)
        insert_batches(db, "INSERT INTO posts VALUES (?, ?, ?, ?)", posts())
        print("Inserting follows...", flush=True)
        insert_batches(db, "INSERT INTO follows VALUES (?, ?, ?)", follows())
        print("Inserting likes...", flush=True)
        insert_batches(db, "INSERT INTO likes VALUES (?, ?, ?)", likes())
        actual = row_counts(db)
        if actual != expected:
            raise RuntimeError(f"unexpected row counts: {actual}")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("foreign key check failed")

    db.execute("ANALYZE")
    print(f"Seeded {args.db}: {actual}")
    print("Login example: loaduser00001 with the password supplied to --password")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "blog_v2.db")
    parser.add_argument("--users", type=positive_int, default=10_000)
    parser.add_argument("--posts", type=positive_int, default=200_000)
    parser.add_argument("--follows", type=nonnegative_int, default=500_000)
    parser.add_argument("--likes", type=nonnegative_int, default=482_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--password", default="LoadTest123!")
    args = parser.parse_args()

    with sqlite3.connect(args.db, timeout=30) as db:
        db.execute("PRAGMA foreign_keys = ON")
        seed(db, args)


if __name__ == "__main__":
    main()
