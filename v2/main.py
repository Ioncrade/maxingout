import base64
import gc
import hashlib
import hmac
import os
import re
import sqlite3
import time

import orjson
from fastapi import FastAPI, Request
from fastapi.responses import Response
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from starlette.exceptions import HTTPException as StarletteHTTPException
from dotenv import load_dotenv

load_dotenv()

SQLITE_PATH = os.environ["SQLITE_PATH"]
JWT_SECRET = os.environ["JWT_SECRET"].encode()
START = time.monotonic()
MAX_ID = 2**63 - 1  # SQLite's INTEGER range; larger ids cannot exist
JWT_TTL_SECONDS = 3600
password_hash = PasswordHash((Argon2Hasher(time_cost=2, memory_cost=65536, parallelism=4),))

# --- database ---------------------------------------------------------------------------------

# Autocommit (isolation_level=None): every INSERT is its own transaction, committed before
# execute()/fetchall() returns, so a 201 is only sent for a committed row.
db = sqlite3.connect(SQLITE_PATH, isolation_level=None, check_same_thread=False, cached_statements=32)
db.execute("PRAGMA journal_mode = WAL")
db.execute("PRAGMA synchronous = NORMAL")  # rule 6: WAL + NORMAL
db.execute("PRAGMA busy_timeout = 5000")
db.execute("PRAGMA mmap_size = 1073741824")  # read the file through the OS page cache, no copies
db.execute("PRAGMA cache_size = -65536")  # 64 MiB
db.execute("PRAGMA temp_store = MEMORY")
db.execute("PRAGMA foreign_keys = ON")

POST_SELECT = """
SELECT p.id, p.author_id, p.content, p.created_at,
       (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS like_count,
       EXISTS (SELECT 1 FROM likes l WHERE l.user_id = ?1 AND l.post_id = p.id) AS liked_by_me
FROM posts p
"""
TIMELINE_SQL = POST_SELECT + """
WHERE p.author_id IN (SELECT followee_id FROM follows WHERE follower_id = ?1
                      UNION ALL SELECT ?1)
  AND p.id < ?2
ORDER BY p.id DESC
LIMIT ?3"""
POST_SQL = POST_SELECT + " WHERE p.id = ?2"
INSERT_POST_SQL = "INSERT INTO posts (author_id, content, created_at) VALUES (?, ?, ?) RETURNING id"
# Inserts only if the post exists; 0 changes means "already liked" or "no such post".
INSERT_LIKE_SQL = """
INSERT INTO likes (user_id, post_id, created_at)
SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM posts WHERE id = ?2)
ON CONFLICT (user_id, post_id) DO NOTHING
"""
POST_EXISTS_SQL = "SELECT 1 FROM posts WHERE id = ?"
USER_EXISTS_SQL = "SELECT 1 FROM users WHERE id = ?"
LIKE_COUNT_SQL = "SELECT COUNT(*) FROM likes WHERE post_id = ?"
REGISTER_SQL = "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?) RETURNING id"
LOGIN_SQL = "SELECT id, password_hash FROM users WHERE username = ? LIMIT 1"
UNLIKE_SQL = "DELETE FROM likes WHERE user_id = ? AND post_id = ?"
FOLLOW_SQL = """
INSERT INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)
ON CONFLICT (follower_id, followee_id) DO NOTHING
"""
UNFOLLOW_SQL = "DELETE FROM follows WHERE follower_id = ? AND followee_id = ?"
USER_SQL = """
SELECT u.id, u.username,
       (SELECT COUNT(*) FROM follows WHERE followee_id = u.id) AS followers,
       (SELECT COUNT(*) FROM follows WHERE follower_id = u.id) AS following,
       (SELECT COUNT(*) FROM posts WHERE author_id = u.id) AS posts
FROM users u WHERE u.id = ?
"""

# --- responses --------------------------------------------------------------------------------


def json_response(status: int, data) -> Response:
    return Response(orjson.dumps(data), status_code=status, media_type="application/json")


def error(status: int, message: str) -> Response:
    codes = {400: "bad_request", 401: "unauthorized", 404: "not_found", 409: "conflict", 503: "unavailable"}
    return json_response(status, {"error": {"code": codes.get(status, "error"), "message": message}})


def parse_id(raw: str):
    """A positive integer in plain decimal digits, else None."""
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 19:
        return None
    n = int(raw)
    return n if 0 < n <= MAX_ID else None


# --- auth -------------------------------------------------------------------------------------

B64URL = re.compile(r"[A-Za-z0-9_-]*")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    if not B64URL.fullmatch(s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def create_token(user_id: int, username: str) -> str:
    header = b64url_encode(orjson.dumps({"alg": "HS256", "typ": "JWT"}))
    issued_at = int(time.time())
    payload = b64url_encode(orjson.dumps({"sub": str(user_id), "username": username,
                                         "iat": issued_at, "exp": issued_at + JWT_TTL_SECONDS}))
    signing_input = f"{header}.{payload}"
    signature = hmac.new(JWT_SECRET, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def authenticate(request: Request):
    """Returns (user_id, username), or an error Response."""
    header = request.headers.get("authorization")
    if header is None or not header.startswith("Bearer "):
        return error(401, "missing bearer token")
    try:
        head_b64, payload_b64, sig_b64 = header[7:].split(".")
        head = orjson.loads(b64url_decode(head_b64))
        if not isinstance(head, dict) or head.get("alg") != "HS256":
            raise ValueError("alg")
        digest = hmac.new(JWT_SECRET, f"{head_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b"=")
        if not hmac.compare_digest(expected, sig_b64.encode()):
            raise ValueError("signature")
        payload = orjson.loads(b64url_decode(payload_b64))
        if not isinstance(payload, dict):
            raise ValueError("payload")
        now = int(time.time())
        exp = payload.get("exp")
        if type(exp) is not int or now >= exp:
            raise ValueError("exp")
        nbf = payload.get("nbf")
        if nbf is not None and (not isinstance(nbf, (int, float)) or isinstance(nbf, bool) or now < nbf):
            raise ValueError("nbf")
    except (ValueError, UnicodeError):  # includes orjson.JSONDecodeError and binascii.Error
        return error(401, "invalid or expired token")
    sub = payload.get("sub")
    username = payload.get("username")
    user_id = parse_id(sub) if isinstance(sub, str) else None
    if user_id is None or not isinstance(username, str) or not username:
        return error(401, "invalid token payload")
    return user_id, username


# --- app --------------------------------------------------------------------------------------

app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404:
        return error(404, "not found")
    return error(exc.status_code, str(exc.detail).lower())


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    return error(500, "internal server error")


@app.get("/health")
async def health():
    try:
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('users', 'posts', 'likes', 'follows')"
        )}
        if tables != {"users", "posts", "likes", "follows"}:
            raise sqlite3.DatabaseError("incomplete schema")
    except sqlite3.DatabaseError:
        return json_response(503, {"status": "error", "db": "down"})
    return json_response(200, {"status": "ok", "db": "ok", "uptime_s": int(time.monotonic() - START)})


@app.post("/auth/register")
async def register(request: Request):
    try:
        data = orjson.loads(await request.body())
    except orjson.JSONDecodeError:
        return error(400, "invalid request")
    if not isinstance(data, dict):
        return error(400, "invalid request")
    username = data.get("username")
    password = data.get("password")
    if (not isinstance(username, str) or not 3 <= len(username) <= 30 or "\x00" in username
            or not isinstance(password, str) or not 8 <= len(password) <= 128):
        return error(400, "invalid request")
    hashed = password_hash.hash(password)
    try:
        user_id = db.execute(REGISTER_SQL, (username, hashed, time.time_ns() // 1_000_000)).fetchall()[0][0]
    except sqlite3.IntegrityError:
        return error(409, "Username is already registered")
    return json_response(201, {"id": user_id, "username": username})


@app.post("/auth/login")
async def login(request: Request):
    try:
        data = orjson.loads(await request.body())
    except orjson.JSONDecodeError:
        return error(400, "invalid request")
    if not isinstance(data, dict) or not isinstance(data.get("username"), str) or not isinstance(data.get("password"), str):
        return error(400, "invalid request")
    row = db.execute(LOGIN_SQL, (data["username"],)).fetchone()
    if row is None or not password_hash.verify(data["password"], row[1]):
        return error(401, "Invalid username or password")
    return json_response(200, {"token": create_token(row[0], data["username"])})


@app.get("/posts/{id}")
async def get_post(id: str, request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    pid = parse_id(id)
    if pid is None:
        return error(404, "not found")
    row = db.execute(POST_SQL, (user[0], pid)).fetchone()
    if row is None:
        return error(404, "post not found")
    return json_response(200, {"id": row[0], "author_id": row[1], "content": row[2],
                               "created_at": row[3], "like_count": row[4], "liked_by_me": bool(row[5])})


@app.get("/timeline")
async def timeline(request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    limit_raw = request.query_params.get("limit", "20")
    cursor_raw = request.query_params.get("cursor", str(MAX_ID))
    limit = parse_id(limit_raw)
    cursor = parse_id(cursor_raw)
    if limit is None or cursor is None:
        return error(400, "invalid request")
    limit = min(limit, 50)
    rows = db.execute(TIMELINE_SQL, (user[0], cursor, limit + 1)).fetchall()
    items = [{"id": r[0], "author_id": r[1], "content": r[2], "created_at": r[3],
              "like_count": r[4], "liked_by_me": bool(r[5])} for r in rows[:limit]]
    next_cursor = items[-1]["id"] if len(rows) > limit else None
    return json_response(200, {"items": items, "next_cursor": next_cursor})


@app.post("/posts")
async def create_post(request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    try:
        data = orjson.loads(await request.body())
    except orjson.JSONDecodeError:
        return error(400, "invalid request")
    content = data.get("content") if isinstance(data, dict) else None
    if not isinstance(content, str) or not 1 <= len(content) <= 280 or "\x00" in content:
        return error(400, "invalid request")
    created_at = time.time_ns() // 1_000_000
    # fetchall() steps the statement to completion, which commits the autocommit transaction.
    post_id = db.execute(INSERT_POST_SQL, (user[0], content, created_at)).fetchall()[0][0]
    return json_response(201, {"id": post_id, "author_id": user[0],
                               "content": content, "created_at": created_at})


@app.post("/posts/{id}/like")
async def like_post(id: str, request: Request):
    user = authenticate(request)  # auth before the id, per the spec
    if isinstance(user, Response):
        return user
    pid = parse_id(id)
    if pid is None:
        return error(404, "not found")
    inserted = db.execute(INSERT_LIKE_SQL, (user[0], pid, time.time_ns() // 1_000_000)).rowcount
    if inserted == 0 and db.execute(POST_EXISTS_SQL, (pid,)).fetchone() is None:
        return error(404, "post not found")
    count = db.execute(LIKE_COUNT_SQL, (pid,)).fetchone()[0]
    return json_response(200, {"liked": True, "like_count": count})


@app.delete("/posts/{id}/like")
async def unlike_post(id: str, request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    pid = parse_id(id)
    if pid is None:
        return error(404, "not found")
    if db.execute(POST_EXISTS_SQL, (pid,)).fetchone() is None:
        return error(404, "post not found")
    db.execute(UNLIKE_SQL, (user[0], pid))
    count = db.execute(LIKE_COUNT_SQL, (pid,)).fetchone()[0]
    return json_response(200, {"liked": False, "like_count": count})


@app.post("/users/{id}/follow")
async def follow(id: str, request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    uid = parse_id(id)
    if uid is None:
        return error(404, "not found")
    if uid == user[0]:
        return error(400, "cannot follow yourself")
    if db.execute(USER_EXISTS_SQL, (uid,)).fetchone() is None:
        return error(404, "user not found")
    db.execute(FOLLOW_SQL, (user[0], uid, time.time_ns() // 1_000_000))
    return json_response(200, {"following": True})


@app.delete("/users/{id}/follow")
async def unfollow(id: str, request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    uid = parse_id(id)
    if uid is None:
        return error(404, "not found")
    if uid == user[0]:
        return error(400, "cannot follow yourself")
    if db.execute(USER_EXISTS_SQL, (uid,)).fetchone() is None:
        return error(404, "user not found")
    db.execute(UNFOLLOW_SQL, (user[0], uid))
    return json_response(200, {"following": False})


@app.get("/users/{id}")
async def get_user(id: str, request: Request):
    user = authenticate(request)
    if isinstance(user, Response):
        return user
    uid = parse_id(id)
    if uid is None:
        return error(404, "not found")
    row = db.execute(USER_SQL, (uid,)).fetchone()
    if row is None:
        return error(404, "user not found")
    return json_response(200, {"id": row[0], "username": row[1], "followers": row[2],
                               "following": row[3], "posts": row[4]})


# Request handling allocates almost nothing that forms reference cycles, so the cyclic GC mostly
# wastes time walking long-lived objects. Freeze everything created at import and run it less often.
gc.collect()
gc.freeze()
gc.set_threshold(50_000, 20, 20)
