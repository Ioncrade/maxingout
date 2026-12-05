"""API behavior against a fresh SQLite database for every test."""

import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

import httpx
import orjson

try:
    import uvloop
except ImportError:  # uvloop is unavailable on some platforms.
    uvloop = None


# main.py reads these at import time. Tests must never connect to blog.db.
os.environ["SQLLITE_PATH"] = ":memory:"
os.environ["JWT_SECRET"] = "local-api-test-secret"

import main  # noqa: E402


class ApiTests(unittest.IsolatedAsyncioTestCase):
    loop_factory = staticmethod(uvloop.new_event_loop) if uvloop else None

    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db_path = Path(self.directory.name) / "api.db"
        with closing(sqlite3.connect(self.db_path)) as db:
            db.executescript((Path(__file__).resolve().parents[1] / "schema.sql").read_text())

        async def test_db():
            db = sqlite3.connect(self.db_path, check_same_thread=False)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            try:
                yield db
            finally:
                db.close()

        main.router.dependency_overrides[main.get_db] = test_db
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main.router), base_url="http://test"
        )

    async def asyncTearDown(self):
        await self.client.aclose()
        main.router.dependency_overrides.clear()
        self.directory.cleanup()

    def signed_token(self, payload, header=None):
        header = header or {"alg": "HS256", "typ": "JWT"}
        head = main.b64url_encode(orjson.dumps(header))
        body = main.b64url_encode(orjson.dumps(payload))
        return f"{head}.{body}.{main.sign(f'{head}.{body}')}"

    def bearer(self, token):
        return {"Authorization": f"Bearer {token}"}

    async def register(self, username):
        response = await self.client.post(
            "/auth/register", json={"username": username, "password": "TestPass123!"}
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    async def login(self, username):
        response = await self.client.post(
            "/auth/login", json={"username": username, "password": "TestPass123!"}
        )
        self.assertEqual(response.status_code, 200, response.text)
        return self.bearer(response.json()["token"])

    async def test_missing_non_bearer_and_malformed_tokens(self):
        for headers in ({}, {"Authorization": "Basic abc"},
                        self.bearer("bad.token"), self.bearer("x.y.z")):
            with self.subTest(headers=headers):
                response = await self.client.get("/timeline", headers=headers)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json()["error"]["code"], "unauthorized")

    async def test_every_content_route_requires_a_token(self):
        cases = (
            ("GET", "/posts/1", None),
            ("GET", "/timeline", None),
            ("GET", "/users/1", None),
            ("POST", "/posts", {"content": "new post"}),
            ("POST", "/posts/1/like", None),
            ("DELETE", "/posts/1/like", None),
            ("POST", "/users/1/follow", None),
            ("DELETE", "/users/1/follow", None),
        )
        for method, path, body in cases:
            with self.subTest(method=method, path=path):
                response = await self.client.request(method, path, json=body)
                self.assertEqual(response.status_code, 401, response.text)
                self.assertEqual(response.json()["error"]["code"], "unauthorized")

    async def test_login_and_registration_ignore_auth_header(self):
        invalid = {"Authorization": "Bearer invalid"}
        response = await self.client.post(
            "/auth/register", headers=invalid,
            json={"username": "alice", "password": "TestPass123!"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        response = await self.client.post(
            "/auth/login", headers=invalid,
            json={"username": "alice", "password": "TestPass123!"},
        )
        self.assertEqual(response.status_code, 200, response.text)

    async def test_health_checks_the_database_schema(self):
        response = await self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("DROP TABLE follows")
            db.commit()
        response = await self.client.get("/health")
        self.assertEqual(response.status_code, 503)

    async def test_tampered_and_unsigned_tokens(self):
        valid = main.create_token(1, "alice")
        head, body, signature = valid.split(".")
        tampered = f"{head}.{body}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}"
        unsigned = f"{main.b64url_encode(orjson.dumps({'alg': 'none'}))}.{body}."
        for token in (tampered, unsigned):
            with self.subTest(token=token):
                response = await self.client.get("/timeline", headers=self.bearer(token))
                self.assertEqual(response.status_code, 401)

    async def test_bad_claims_and_expired_token(self):
        cases = (
            {"sub": "1", "exp": int(time.time()) + 60},
            {"sub": "not-an-integer", "username": "alice", "exp": int(time.time()) + 60},
            {"sub": "1", "username": "alice", "exp": int(time.time()) - 1},
            {"sub": "1", "username": "alice"},
        )
        for payload in cases:
            with self.subTest(payload=payload):
                response = await self.client.get(
                    "/timeline", headers=self.bearer(self.signed_token(payload))
                )
                self.assertEqual(response.status_code, 401)

    async def test_auth_precedes_resource_errors(self):
        bad_headers = self.bearer("malformed")
        good_headers = self.bearer(main.create_token(1, "alice"))
        for method, path in (("POST", "/posts/999/like"),
                             ("POST", "/users/999/follow")):
            with self.subTest(path=path):
                response = await self.client.request(method, path, headers=bad_headers)
                self.assertEqual(response.status_code, 401)
                response = await self.client.request(method, path, headers=good_headers)
                self.assertEqual(response.status_code, 404)
        response = await self.client.post("/posts", json={}, headers=bad_headers)
        self.assertEqual(response.status_code, 401)

    async def test_validation_conflict_and_not_found_errors(self):
        response = await self.client.post("/auth/register", json={"password": "TestPass123!"})
        self.assertEqual(response.status_code, 400)
        response = await self.client.post("/auth/login", json={"password": "TestPass123!"})
        self.assertEqual(response.status_code, 400)
        await self.register("alice")
        response = await self.client.post(
            "/auth/register", json={"username": "alice", "password": "TestPass123!"}
        )
        self.assertEqual(response.status_code, 409)
        response = await self.client.post(
            "/auth/login", json={"username": "alice", "password": "wrong"}
        )
        self.assertEqual(response.status_code, 401)
        headers = await self.login("alice")
        response = await self.client.post("/posts", json={"content": ""}, headers=headers)
        self.assertEqual(response.status_code, 400)
        self.assertEqual((await self.client.get("/posts/999", headers=headers)).status_code, 404)
        self.assertEqual((await self.client.get("/users/not-an-id", headers=headers)).status_code, 404)
        self.assertEqual((await self.client.post("/users/1/follow", headers=headers)).status_code, 400)
        self.assertEqual((await self.client.post("/posts/999/like", headers=headers)).status_code, 404)
        self.assertEqual((await self.client.post("/users/999/follow", headers=headers)).status_code, 404)

    async def test_like_and_follow_idempotency(self):
        author_id = await self.register("author")
        reader_id = await self.register("reader")
        author = await self.login("author")
        reader = await self.login("reader")
        post = await self.client.post("/posts", json={"content": "hello"}, headers=author)
        self.assertEqual(post.status_code, 201)
        post_id = post.json()["id"]

        for _ in range(2):
            response = await self.client.post(f"/posts/{post_id}/like", headers=reader)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["like_count"], 1)
            response = await self.client.post(f"/users/{author_id}/follow", headers=reader)
            self.assertEqual(response.status_code, 200)
        self.assertEqual((await self.client.get(f"/users/{reader_id}", headers=reader)).json()["following"], 1)

        for _ in range(2):
            response = await self.client.delete(f"/posts/{post_id}/like", headers=reader)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["like_count"], 0)
            response = await self.client.delete(f"/users/{author_id}/follow", headers=reader)
            self.assertEqual(response.status_code, 200)
        self.assertEqual((await self.client.get(f"/users/{reader_id}", headers=reader)).json()["following"], 0)

    async def test_end_to_end_write_read_consistency(self):
        author_id = await self.register("author")
        reader_id = await self.register("reader")
        author = await self.login("author")
        reader = await self.login("reader")

        created = await self.client.post(
            "/posts", json={"content": "a new post"}, headers=author
        )
        self.assertEqual(created.status_code, 201)
        post_id = created.json()["id"]
        self.assertEqual((await self.client.get(f"/posts/{post_id}", headers=author)).json()["content"], "a new post")

        self.assertEqual((await self.client.post(
            f"/users/{author_id}/follow", headers=reader
        )).status_code, 200)
        timeline = await self.client.get("/timeline", headers=reader)
        self.assertEqual([item["id"] for item in timeline.json()["items"]], [post_id])

        self.assertEqual((await self.client.post(
            f"/posts/{post_id}/like", headers=reader
        )).status_code, 200)
        reader_view = (await self.client.get(f"/posts/{post_id}", headers=reader)).json()
        author_view = (await self.client.get(f"/posts/{post_id}", headers=author)).json()
        self.assertEqual(reader_view["like_count"], 1)
        self.assertTrue(reader_view["liked_by_me"])
        self.assertFalse(author_view["liked_by_me"])
        self.assertEqual((await self.client.get("/timeline", headers=reader)).json()["items"][0]["like_count"], 1)
        self.assertEqual((await self.client.get(f"/users/{author_id}", headers=reader)).json()["followers"], 1)
        self.assertEqual((await self.client.get(f"/users/{author_id}", headers=reader)).json()["posts"], 1)
        self.assertEqual((await self.client.get(f"/users/{reader_id}", headers=reader)).json()["following"], 1)

        await self.client.delete(f"/posts/{post_id}/like", headers=reader)
        self.assertEqual((await self.client.get(f"/posts/{post_id}", headers=reader)).json()["like_count"], 0)
        await self.client.delete(f"/users/{author_id}/follow", headers=reader)
        self.assertEqual((await self.client.get("/timeline", headers=reader)).json()["items"], [])


if __name__ == "__main__":
    unittest.main()
