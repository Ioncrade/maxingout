# Setup from a fresh clone

Install `uv`, then run these commands from the repository root:

```bash
cd v1
uv sync --locked
uv run python -c 'import secrets; from pathlib import Path; Path(".env").write_text("JWT_SECRET=" + secrets.token_urlsafe(32) + "\n")'
uv run python seed.py
uv run python main.py
```

The `.env` file and `blog.db` are local files and are excluded from Git. Open a
second terminal in `v1` to run tests or the k6 benchmark.

# Load test data

Run `uv run python seed.py` to populate `blog.db` with 10,000 users, 200,000
posts, 500,000 follows, and 482,000 likes. The script creates the schema from
`schema.sql` when the database file does not exist. It refuses a partially
populated database and can be rerun safely once the requested counts exist.

Seeded usernames are `loaduser00001` through `loaduser10000`; every account
uses the password `LoadTest123!` by default. Use `--password` to choose a
different test password. The script also accepts `--db`, `--users`, `--posts`,
`--follows`, `--likes`, and `--seed` for smaller or repeatable test datasets.

For k6, a login request to `POST /auth/login` with
`{"username":"loaduser00001","password":"LoadTest123!"}` returns a bearer
token. Set `JWT_SECRET` to a non-empty value in `.env` or the environment, then
run `.venv/bin/python main.py`. The app uses the project `blog.db` by default;
set `SQLITE_PATH` to use another database (`SQLLITE_PATH` is also accepted for
compatibility). Relative paths are resolved from this project directory. The
direct run path lets Uvicorn select `uvloop` when it is available.
Non-empty process environment values take priority; empty values fall back to
the project `.env` file.

# API tests

Run `.venv/bin/python -m unittest discover -v` from the project directory.
The tests in `test/` use a fresh temporary SQLite database for each case and
cover JWT failures, validation and resource errors, repeated likes and follows,
and write/read consistency across registration, posts, timelines, and profiles.
Login tokens expire after one hour. Login, registration, and `/health` are
public; all post, timeline, and user routes require a valid JWT. The `/health`
route checks that all four database tables exist.

# k6 load test

Start the API in one terminal with `.venv/bin/python main.py`. In another
terminal, run `k6 run -e VUS=100 bench/load.js`. The script ramps to 100 virtual
users over one minute, holds for two minutes, then ramps down over 30 seconds.
During setup it registers and logs in one test account, checks `/health`, and
calls each content route once. It also checks that anonymous requests to the
protected routes return 401. Each VU then logs in as a seeded account, reads
its timeline and a post, and occasionally reads a profile, likes or unlikes,
follows or unfollows, and writes a post. Expected 401 responses do not count
toward `http_req_failed`.

Use `-e VUS=500` to change the target. `BASE_URL` defaults to
`http://127.0.0.1:8000`; `PASSWORD` defaults to `LoadTest123!`; `USER_COUNT`
defaults to 10000. `RAMP_UP`, `DURATION`, and `RAMP_DOWN` control the stages.
Virtual users beyond `USER_COUNT` reuse seeded accounts. The script changes
the database, so use a fresh seed for comparable runs. k6 reports a failed
threshold if p95 exceeds 500 ms, p99 exceeds 1000 ms, unexpected HTTP failures
reach 1%, or checks fall to 99% or less.
