/**
 * Microblog load test based on demo.js: one VU is one seeded user browsing.
 *
 *   k6 run -e VUS=100 bench/load.js
 *   k6 run -e BASE_URL=http://127.0.0.1:8000 -e VUS=500 bench/load.js
 *
 * The default 2-minute hold uses the 10,000 accounts from seed.py. Each VU
 * logs in once and refreshes its JWT before the API's 1-hour expiry.
 */
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE_URL = (__ENV.BASE_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');
const VUS = Number(__ENV.VUS || 100);
const USER_COUNT = Number(__ENV.USER_COUNT || 10000);
const PASSWORD = __ENV.PASSWORD || 'LoadTest123!';
const LIKE_PROB = 0.15;
const POST_PROB = 0.02;
const PROFILE_PROB = 0.10;
const FOLLOW_PROB = 0.01;
const UNDO_PROB = 0.25;
const TOKEN_REFRESH_MS = 50 * 60 * 1000;
const EXPECT_401 = http.expectedStatuses(401);
const JSON_HEADERS = { 'Content-Type': 'application/json' };

if (!Number.isInteger(VUS) || VUS < 1 || !Number.isInteger(USER_COUNT) || USER_COUNT < 1) {
  throw new Error('VUS and USER_COUNT must be positive integers');
}

export const options = {
  scenarios: {
    users: {
      executor: 'ramping-vus',
      stages: [
        { duration: __ENV.RAMP_UP || '60s', target: VUS },
        { duration: __ENV.DURATION || '2m', target: VUS },
        { duration: __ENV.RAMP_DOWN || '30s', target: 0 },
      ],
      gracefulRampDown: '10s',
    },
  },
  thresholds: {
    http_req_duration: ['p(95)<500', 'p(99)<1000'],
    http_req_failed: ['rate<0.01'],
    checks: ['rate>0.99'],
  },
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
};

const between = (lo, hi) => lo + Math.random() * (hi - lo);
const pick = (items) => items[Math.floor(Math.random() * items.length)];
const json = (response) => {
  try {
    return response.json();
  } catch (_) {
    return null;
  }
};

function requireCheck(response, label, predicate) {
  if (!check(response, { [label]: predicate })) {
    throw new Error(`${label}: HTTP ${response.status}`);
  }
}

let token = null;
let tokenRefreshAt = 0;

function authHeaders() {
  return { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
}

function login(username) {
  if (token && Date.now() < tokenRefreshAt) return true;
  const response = http.post(
    `${BASE_URL}/auth/login`,
    JSON.stringify({ username, password: PASSWORD }),
    { headers: JSON_HEADERS, tags: { name: 'POST /auth/login' } },
  );
  const body = json(response);
  if (!check(response, {
    'login returns a token': (r) => r.status === 200 && typeof body?.token === 'string'
      && body.token.length > 0,
  })) return false;
  token = body.token;
  tokenRefreshAt = Date.now() + TOKEN_REFRESH_MS;
  return true;
}

function checkAnonymousAccess() {
  const anonymous = (name) => ({
    tags: { name },
    responseCallback: EXPECT_401,
  });
  requireCheck(http.get(`${BASE_URL}/timeline`, anonymous('GET /timeline anonymous')),
    'anonymous timeline denied', (r) => r.status === 401);
  requireCheck(http.get(`${BASE_URL}/posts/1`, anonymous('GET /posts/:id anonymous')),
    'anonymous post read denied', (r) => r.status === 401);
  requireCheck(http.get(`${BASE_URL}/users/1`, anonymous('GET /users/:id anonymous')),
    'anonymous profile denied', (r) => r.status === 401);
  requireCheck(http.post(`${BASE_URL}/posts/1/like`, null,
    anonymous('POST /posts/:id/like anonymous')),
  'anonymous like denied', (r) => r.status === 401);
  requireCheck(http.del(`${BASE_URL}/posts/1/like`, null,
    anonymous('DELETE /posts/:id/like anonymous')),
  'anonymous unlike denied', (r) => r.status === 401);
  requireCheck(http.post(`${BASE_URL}/users/1/follow`, null,
    anonymous('POST /users/:id/follow anonymous')),
  'anonymous follow denied', (r) => r.status === 401);
  requireCheck(http.del(`${BASE_URL}/users/1/follow`, null,
    anonymous('DELETE /users/:id/follow anonymous')),
  'anonymous unfollow denied', (r) => r.status === 401);
  requireCheck(http.post(`${BASE_URL}/posts`, JSON.stringify({ content: 'unauthorized post' }), {
    ...anonymous('POST /posts anonymous'), headers: JSON_HEADERS,
  }), 'anonymous post denied', (r) => r.status === 401);
}

export function setup() {
  checkAnonymousAccess();

  const username = `bench${Date.now()}`;
  const registered = http.post(`${BASE_URL}/auth/register`,
    JSON.stringify({ username, password: PASSWORD }), {
      headers: JSON_HEADERS, tags: { name: 'POST /auth/register' },
    });
  const registeredBody = json(registered);
  requireCheck(registered, 'register 201', (r) => r.status === 201
    && registeredBody?.username === username && typeof registeredBody?.id === 'number');
  if (!login(username)) throw new Error('Login failed during setup');

  const health = http.get(`${BASE_URL}/health`, {
    tags: { name: 'GET /health' },
  });
  requireCheck(health, 'health 200', (r) => r.status === 200);

  const content = `setup post from ${username}`;
  const created = http.post(`${BASE_URL}/posts`, JSON.stringify({ content }), {
    headers: authHeaders(), tags: { name: 'POST /posts' },
  });
  const createdBody = json(created);
  requireCheck(created, 'setup post 201', (r) => r.status === 201
    && createdBody?.content === content && typeof createdBody?.id === 'number');
  const postId = createdBody.id;

  const detail = http.get(`${BASE_URL}/posts/${postId}`, {
    headers: authHeaders(), tags: { name: 'GET /posts/:id' },
  });
  requireCheck(detail, 'setup post readable', (r) => r.status === 200
    && json(r)?.id === postId);
  const profile = http.get(`${BASE_URL}/users/${registeredBody.id}`, {
    headers: authHeaders(), tags: { name: 'GET /users/:id' },
  });
  requireCheck(profile, 'setup profile readable', (r) => r.status === 200
    && json(r)?.posts === 1);

  const liked = http.post(`${BASE_URL}/posts/${postId}/like`, null, {
    headers: authHeaders(), tags: { name: 'POST /posts/:id/like' },
  });
  requireCheck(liked, 'setup like 200', (r) => r.status === 200
    && json(r)?.liked === true);
  const unliked = http.del(`${BASE_URL}/posts/${postId}/like`, null, {
    headers: authHeaders(), tags: { name: 'DELETE /posts/:id/like' },
  });
  requireCheck(unliked, 'setup unlike 200', (r) => r.status === 200
    && json(r)?.liked === false);

  const followed = http.post(`${BASE_URL}/users/1/follow`, null, {
    headers: authHeaders(), tags: { name: 'POST /users/:id/follow' },
  });
  requireCheck(followed, 'setup follow 200', (r) => r.status === 200
    && json(r)?.following === true);
  const timeline = http.get(`${BASE_URL}/timeline`, {
    headers: authHeaders(), tags: { name: 'GET /timeline' },
  });
  requireCheck(timeline, 'setup timeline contains post', (r) => r.status === 200
    && json(r)?.items?.some((item) => item.id === postId));
  const unfollowed = http.del(`${BASE_URL}/users/1/follow`, null, {
    headers: authHeaders(), tags: { name: 'DELETE /users/:id/follow' },
  });
  requireCheck(unfollowed, 'setup unfollow 200', (r) => r.status === 200
    && json(r)?.following === false);
}

export default function () {
  const userId = ((__VU - 1) % USER_COUNT) + 1;
  const username = `loaduser${String(userId).padStart(5, '0')}`;
  if (__ITER === 0) {
    sleep(between(0, 5)); // spread out VUs that start in the same tick
  }
  if (!login(username)) {
    sleep(between(3, 7));
    return;
  }

  const feed = http.get(`${BASE_URL}/timeline`, {
    headers: authHeaders(), tags: { name: 'GET /timeline' },
  });
  const feedBody = json(feed);
  const items = feedBody?.items;
  if (!check(feed, {
    'timeline has posts': (r) => r.status === 200 && Array.isArray(items) && items.length > 0
      && typeof items[0].id === 'number' && typeof items[0].author_id === 'number'
      && typeof items[0].content === 'string',
  })) {
    sleep(between(3, 7));
    return;
  }
  const selected = pick(items);
  sleep(between(3, 7));

  const detail = http.get(`${BASE_URL}/posts/${selected.id}`, {
    headers: authHeaders(), tags: { name: 'GET /posts/:id' },
  });
  const post = json(detail);
  check(detail, {
    'post matches timeline': (r) => r.status === 200 && post?.id === selected.id
      && post?.author_id === selected.author_id && typeof post?.like_count === 'number'
      && typeof post?.liked_by_me === 'boolean' && typeof post?.created_at === 'number',
  });
  sleep(between(3, 8));

  if (Math.random() < PROFILE_PROB) {
    const profile = http.get(`${BASE_URL}/users/${selected.author_id}`, {
      headers: authHeaders(), tags: { name: 'GET /users/:id' },
    });
    const profileBody = json(profile);
    check(profile, {
      'profile 200': (r) => r.status === 200 && profileBody?.id === selected.author_id
        && typeof profileBody?.followers === 'number'
        && typeof profileBody?.following === 'number'
        && typeof profileBody?.posts === 'number',
    });
  }

  if (Math.random() < LIKE_PROB) {
    const liked = http.post(`${BASE_URL}/posts/${selected.id}/like`, null, {
      headers: authHeaders(), tags: { name: 'POST /posts/:id/like' },
    });
    const likedBody = json(liked);
    check(liked, {
      'like 200': (r) => r.status === 200 && likedBody?.liked === true
        && typeof likedBody?.like_count === 'number',
    });
    if (Math.random() < UNDO_PROB) {
      const unliked = http.del(`${BASE_URL}/posts/${selected.id}/like`, null, {
        headers: authHeaders(), tags: { name: 'DELETE /posts/:id/like' },
      });
      const unlikedBody = json(unliked);
      check(unliked, {
        'unlike 200': (r) => r.status === 200 && unlikedBody?.liked === false,
      });
    }
  }

  if (selected.author_id !== userId && Math.random() < FOLLOW_PROB) {
    const followed = http.post(`${BASE_URL}/users/${selected.author_id}/follow`, null, {
      headers: authHeaders(), tags: { name: 'POST /users/:id/follow' },
    });
    const followedBody = json(followed);
    check(followed, {
      'follow 200': (r) => r.status === 200 && followedBody?.following === true,
    });
    if (Math.random() < UNDO_PROB) {
      const unfollowed = http.del(`${BASE_URL}/users/${selected.author_id}/follow`, null, {
        headers: authHeaders(), tags: { name: 'DELETE /users/:id/follow' },
      });
      const unfollowedBody = json(unfollowed);
      check(unfollowed, {
        'unfollow 200': (r) => r.status === 200 && unfollowedBody?.following === false,
      });
    }
  }

  if (Math.random() < POST_PROB) {
    const content = `${username} wrote at ${new Date().toISOString()} (VU ${__VU}, iter ${__ITER})`;
    const created = http.post(`${BASE_URL}/posts`, JSON.stringify({ content }), {
      headers: authHeaders(), tags: { name: 'POST /posts' },
    });
    const createdBody = json(created);
    check(created, {
      'create 201': (r) => r.status === 201 && createdBody?.author_id === userId
        && createdBody?.content === content,
    });
  }
  sleep(between(5, 15));
}
