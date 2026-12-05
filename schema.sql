-- Microblog v0. Single source of truth for all 4 apps.

BEGIN;

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE CHECK (length(username) BETWEEN 3 AND 30),
    password_hash TEXT    NOT NULL,
    created_at    INTEGER NOT NULL               -- unix ms
) STRICT;

CREATE TABLE posts (
    id         INTEGER PRIMARY KEY,
    author_id  INTEGER NOT NULL REFERENCES users(id),
    content    TEXT    NOT NULL CHECK (length(content) BETWEEN 1 AND 280),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_posts_author ON posts(author_id, id);

CREATE TABLE likes (
    user_id    INTEGER NOT NULL REFERENCES users(id),
    post_id    INTEGER NOT NULL REFERENCES posts(id),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, post_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_likes_post ON likes(post_id);

CREATE TABLE follows (
    follower_id INTEGER NOT NULL REFERENCES users(id),
    followee_id INTEGER NOT NULL REFERENCES users(id),
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (follower_id, followee_id),
    CHECK (follower_id <> followee_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_follows_followee ON follows(followee_id);

COMMIT;