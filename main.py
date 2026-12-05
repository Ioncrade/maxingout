import os
import base64
import re
import time
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import Integer, String
from sqlalchemy.orm import Mapped, mapped_column,DeclarativeBase
import orjson
from dotenv import dotenv_values
from fastapi import APIRouter,FastAPI,status,Request,Depends,HTTPException,Response,Path,Query
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel,Field
from typing import Annotated
import sqlite3
import hashlib
import hmac
from pathlib import Path as FilePath
from sqlite3 import IntegrityError

#------Database -------

project_dir = FilePath(__file__).resolve().parent
file_config = dotenv_values(project_dir / '.env')
configured_db = (os.environ.get('SQLITE_PATH') or os.environ.get('SQLLITE_PATH')
                 or file_config.get('SQLITE_PATH') or file_config.get('SQLLITE_PATH')
                 or 'blog.db')
if configured_db == ':memory:':
    SQLLITE_PATH = configured_db
else:
    db_file = FilePath(configured_db).expanduser()
    SQLLITE_PATH = str((project_dir / db_file).resolve())
if SQLLITE_PATH != ':memory:' and not FilePath(SQLLITE_PATH).is_file():
    raise RuntimeError(f'Database not found: {SQLLITE_PATH}. Run seed.py first')
secret = os.environ.get('JWT_SECRET') or file_config.get('JWT_SECRET')
if not secret:
    raise RuntimeError('JWT_SECRET must be non-empty in the environment or project .env')
JWT_SECRET = secret.encode()
JWT_TTL_SECONDS = 3600
MAX_ID = 2**63 - 1
NO_NUL = r"^[^\x00]*$"


# -----responses -------

class UserCreate(BaseModel):
    username:str = Field(...,min_length=3,max_length=30,pattern=NO_NUL)
    password:str = Field(min_length=8,max_length=128)

class UserOut(BaseModel):
    id:int
    username:str

class UserLogin(BaseModel):
    username:str
    password:str

class PostCreate(BaseModel):
    content:str = Field(...,min_length=1,max_length=280,pattern=NO_NUL)

class PostResponse(BaseModel):
    id:int
    author_id:int
    content:str
    created_at:int
    like_count:int
    liked_by_me:bool = False

class UserDetail(BaseModel):
    id:int
    username:str
    followers:int
    following:int
    posts:int

def json_response(status_code:int, data) -> Response:
    return Response(orjson.dumps(data), status_code=status_code, media_type="application/json")

def error(status_code:int, message:str) -> Response:
    codes = {400:"bad_request",401:"unauthorized",404:"not_found",409:"conflict",503:"unavailable"}
    return json_response(status_code, {"error":{"code":codes.get(status_code,"error"),"message":message}})

def now_ms() -> int:
    return time.time_ns() // 1_000_000


#----- Auth/JWT------
B64URL = re.compile(r"[A-Za-z0-9_-]*")

def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def b64url_decode(s: str) -> bytes:
    if not B64URL.fullmatch(s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def sign(signing_input: str) -> str:
    return b64url_encode(hmac.new(JWT_SECRET, signing_input.encode(), hashlib.sha256).digest())

def create_token(user_id: int, username: str) -> str:
    header = b64url_encode(orjson.dumps({"alg":"HS256","typ":"JWT"}))
    issued_at = int(time.time())
    payload = b64url_encode(orjson.dumps({"sub":str(user_id),"username":username,
                                         "iat":issued_at,"exp":issued_at + JWT_TTL_SECONDS}))
    return f"{header}.{payload}.{sign(f'{header}.{payload}')}"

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
        if not hmac.compare_digest(sign(f"{head_b64}.{payload_b64}").encode(), sig_b64.encode()):
            raise ValueError("signature")
        payload = orjson.loads(b64url_decode(payload_b64))
        subject = payload["sub"]
        username = payload["username"]
        expiry = payload["exp"]
        if (not isinstance(subject, str) or not subject.isdecimal()
                or int(subject) < 1 or not isinstance(username, str) or not username
                or type(expiry) is not int or expiry <= int(time.time())):
            raise ValueError("claims")
        return int(subject), username
    except (ValueError, KeyError, TypeError):
        return error(401, "invalid token")

#----- hashpass

password_hash = PasswordHash((Argon2Hasher(time_cost=2,memory_cost=65536,parallelism=4),))

def hash_password(password:str)->str:
    return password_hash.hash(password)

def verify_password(plain_password:str,hashed_password:str)->bool:
    return password_hash.verify(
        plain_password,
        hashed_password
    )


#----DB Check -------
def get_db():
    conn = sqlite3.connect(SQLLITE_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        yield conn
    finally:
        conn.close()

def post_exists(db:sqlite3.Connection, post_id:int) -> bool:
    return db.execute("SELECT 1 FROM posts WHERE id = ?",(post_id,)).fetchone() is not None

def user_exists(db:sqlite3.Connection, user_id:int) -> bool:
    return db.execute("SELECT 1 FROM users WHERE id = ?",(user_id,)).fetchone() is not None

def like_count(db:sqlite3.Connection, post_id:int) -> int:
    return db.execute("SELECT COUNT(*) FROM likes WHERE post_id = ?",(post_id,)).fetchone()[0]

# ?1 = authenticated viewer id
POST_SELECT = """
SELECT p.id, p.author_id, p.content, p.created_at,
       (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS like_count,
       EXISTS (SELECT 1 FROM likes l WHERE l.user_id = ?1 AND l.post_id = p.id) AS liked_by_me
FROM posts p
"""

#------ORM check------
class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(30), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[int] = mapped_column(Integer, nullable=False)
# ----- API ------

class AuthenticatedRoute(APIRoute):
    def get_route_handler(self):
        route_handler = super().get_route_handler()

        async def authenticated_handler(request: Request):
            auth = authenticate(request)
            if isinstance(auth, Response):
                return auth
            request.state.auth = auth
            return await route_handler(request)

        return authenticated_handler

router = FastAPI()
protected_router = APIRouter(route_class=AuthenticatedRoute)

ItemId = Annotated[int, Path(ge=1, le=MAX_ID)]

@router.exception_handler(HTTPException)
async def http_error(request:Request, exc:HTTPException):
    return error(exc.status_code, exc.detail)

@router.exception_handler(RequestValidationError)
async def validation_error(request:Request, exc:RequestValidationError):
    if any(e["loc"][0] == "path" for e in exc.errors()):
        return error(404, "not found")
    return error(400, "invalid request")

@router.get("/health")
async def health(db:sqlite3.Connection=Depends(get_db)):
    try:
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('users', 'posts', 'likes', 'follows')"
        )}
        if tables != {'users', 'posts', 'likes', 'follows'}:
            raise sqlite3.DatabaseError('incomplete schema')
    except sqlite3.DatabaseError:
        return json_response(503,{"status":"error","db":"down"})
    return json_response(200,{"status":"ok","db":"ok"})


@router.post("/auth/register",response_model=UserOut,status_code=status.HTTP_201_CREATED)
def register(data:UserCreate,db:sqlite3.Connection=Depends(get_db)):
    # user exist in db or not 
    cur = db.cursor()
    cur.execute("SELECT 1 FROM users WHERE username = ? LIMIT 1", (data.username,))
    if cur.fetchone():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered"
        )

    hash_pass = hash_password(data.password)

    try:
        cur.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (data.username, hash_pass, now_ms()))
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="User already exist"
        )

    return UserOut(id=cur.lastrowid, username=data.username)




@router.post("/auth/login")
def login(data:UserLogin,db:sqlite3.Connection=Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT id, password_hash FROM users WHERE username = ? LIMIT 1",(data.username,))

    user = cur.fetchone()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
            )
    stored_hash = user["password_hash"]
    if not verify_password(data.password,stored_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
            )

    return json_response(200,{"token":create_token(user["id"], data.username)})



@protected_router.post("/posts",status_code=status.HTTP_201_CREATED)
async def create_post(data:PostCreate,request:Request,db:sqlite3.Connection=Depends(get_db)):
    auth = request.state.auth
    created_at = now_ms()
    cur = db.execute("INSERT INTO posts (author_id, content, created_at) VALUES (?, ?, ?)",
                     (auth[0], data.content, created_at))
    db.commit()
    return json_response(201,{"id":cur.lastrowid,"author_id":auth[0],
                              "content":data.content,"created_at":created_at})

@protected_router.get("/posts/{id}",response_model=PostResponse)
async def get_post(id:ItemId,request:Request,db:sqlite3.Connection=Depends(get_db)):
    viewer = request.state.auth[0]
    row = db.execute(POST_SELECT + "WHERE p.id = ?2",(viewer, id)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="post not found")
    return PostResponse(**dict(row))


@protected_router.get("/timeline")
async def timeline(request:Request,
                   limit:Annotated[int, Query(ge=1)]=20,
                   cursor:Annotated[int, Query(ge=1, le=MAX_ID)]=MAX_ID,
                   db:sqlite3.Connection=Depends(get_db)):
    auth = request.state.auth
    limit = min(limit, 50)
    rows = db.execute(POST_SELECT + """
        WHERE p.author_id IN (SELECT followee_id FROM follows WHERE follower_id = ?1
                              UNION ALL SELECT ?1)
          AND p.id < ?2
        ORDER BY p.id DESC
        LIMIT ?3""",(auth[0], cursor, limit + 1)).fetchall()
    items = [{**dict(r), "liked_by_me": bool(r["liked_by_me"])} for r in rows[:limit]]
    next_cursor = items[-1]["id"] if len(rows) > limit else None
    return json_response(200,{"items":items,"next_cursor":next_cursor})


@protected_router.post("/posts/{id}/like")
async def like(id:ItemId,request:Request,db:sqlite3.Connection=Depends(get_db)):
    auth = request.state.auth
    if not post_exists(db, id):
        raise HTTPException(status_code=404, detail="post not found")
    db.execute("INSERT INTO likes (user_id, post_id, created_at) VALUES (?, ?, ?) "
               "ON CONFLICT (user_id, post_id) DO NOTHING",(auth[0], id, now_ms()))
    db.commit()
    return json_response(200,{"liked":True,"like_count":like_count(db, id)})

@protected_router.delete("/posts/{id}/like")
async def unlike(id:ItemId,request:Request,db:sqlite3.Connection=Depends(get_db)):
    auth = request.state.auth
    if not post_exists(db, id):
        raise HTTPException(status_code=404, detail="post not found")
    db.execute("DELETE FROM likes WHERE user_id = ? AND post_id = ?",(auth[0], id))
    db.commit()
    return json_response(200,{"liked":False,"like_count":like_count(db, id)})

@protected_router.post("/users/{id}/follow")
async def follow(id:ItemId,request:Request,db:sqlite3.Connection=Depends(get_db)):
    auth = request.state.auth
    if id == auth[0]:
        raise HTTPException(status_code=400, detail="cannot follow yourself")
    if not user_exists(db, id):
        raise HTTPException(status_code=404, detail="user not found")
    db.execute("INSERT INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?) "
               "ON CONFLICT (follower_id, followee_id) DO NOTHING",(auth[0], id, now_ms()))
    db.commit()
    return json_response(200,{"following":True})

@protected_router.delete("/users/{id}/follow")
async def unfollow(id:ItemId,request:Request,db:sqlite3.Connection=Depends(get_db)):
    auth = request.state.auth
    if id == auth[0]:
        raise HTTPException(status_code=400, detail="cannot follow yourself")
    if not user_exists(db, id):
        raise HTTPException(status_code=404, detail="user not found")
    db.execute("DELETE FROM follows WHERE follower_id = ? AND followee_id = ?",(auth[0], id))
    db.commit()
    return json_response(200,{"following":False})

@protected_router.get("/users/{id}",response_model=UserDetail)
async def get_user(id:ItemId,db:sqlite3.Connection=Depends(get_db)):
    row = db.execute("""
        SELECT u.id, u.username,
               (SELECT COUNT(*) FROM follows WHERE followee_id = u.id) AS followers,
               (SELECT COUNT(*) FROM follows WHERE follower_id = u.id) AS following,
               (SELECT COUNT(*) FROM posts   WHERE author_id   = u.id) AS posts
        FROM users u WHERE u.id = ?""",(id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="user not found")
    return UserDetail(**dict(row))


router.include_router(protected_router)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(router, host="127.0.0.1", port=8000, loop="auto")
