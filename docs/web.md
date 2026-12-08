# Web interface

A Flask dashboard on top of the detection engine. It adds no logic of its own: the page reads what the engine produced, and every detection still comes from the hand-written hash tables, graphs and tries.

```
pip install -e ".[web]"
cyber-detector serve            # http://127.0.0.1:5001
```

On macOS, port 5000 belongs to the AirPlay receiver (it answers with 403), which is why the default is 5001. Use `--port` to change it and `--debug` for auto-reload.

## Sign-in

Two accounts exist, `admin` and `analyst`. Passwords come from `CYBER_ADMIN_PASSWORD` and `CYBER_ANALYST_PASSWORD`. If they are not set, the server generates random ones and prints them once at start-up. Nothing is stored in the repository.

| Role | Can do |
|---|---|
| analyst | dashboard, tools |
| admin | everything an analyst can, plus the attack simulator |

## Pages

![Dashboard](figures/web_dashboard.png)

**Dashboard.** Live alert timeline (one lane and one marker shape per attack type, so colour is never the only signal), the latest alerts, top talkers and the real and replay clocks. The traffic is synthetic. It is replayed at 20x from the moment the server starts, so "Current time" is the real clock and "Log time" is the replay clock.

**Attack simulator (admin).** Six buttons, one per attack type. A click builds a burst of attack events with a fresh attacker address and slides them into the replay stream just ahead of the clock. The detectors catch it as they would catch any other traffic.

![Tools](figures/web_tools.png)

**Tools.** *IP lookup* asks the blacklist directly and says which structure answered: the hash table for single addresses or the IP trie for whole networks. *Payload scan* runs the Aho-Corasick automaton over text you type and highlights each signature it finds.

## How it is built

| Layer | File | Job |
|---|---|---|
| App factory | `web/__init__.py` | config, wiring, default accounts |
| Service | `web/services.py` | the only code that touches the engine, behind a lock |
| API | `web/api.py` | JSON endpoints, call the service only |
| Auth | `web/auth.py`, `web/views_auth.py` | hashing, user store, CSRF, login guard, request gate |
| Simulator | `web/simulator.py` | builds attack bursts |
| Tools | `web/tools.py` | read-only lookups on private copies of the structures |

The engine was written for one thread, so web requests never call it directly. The background thread and the simulator both go through the service, which holds one lock.

## Security notes

- **Passwords** are stored as salted scrypt hashes (`hashlib.scrypt`, n=2^14). Verification uses `hmac.compare_digest`. An unknown username is checked against a dummy hash, so response time does not reveal which usernames exist, and the error message is the same for both cases.
- **Sessions** are signed cookies: `HttpOnly`, `SameSite=Lax`, 8-hour lifetime. The session is cleared at sign-in to prevent session fixation. Set `SESSION_COOKIE_SECURE=True` behind HTTPS.
- **CSRF.** Every POST needs a per-session token, in a form field or the `X-CSRF-Token` header.
- **Open redirect.** The `next` parameter after sign-in only accepts same-site paths.
- **Brute force on the login form** is handled by the project's own `BruteForceDetector`: 5 failures in 60 seconds from one address lock it for 5 minutes (HTTP 429 with `Retry-After`), and the alert appears on the dashboard marked "live".
- **XSS.** Alert text can contain an attacker's payload, so the interface writes it with `textContent` only, never `innerHTML`.
- **Caching.** Signed-in responses send `Cache-Control: no-store`.
- **Known limits.** IPv6 clients share one bucket in the login guard, because the core structures only understand IPv4. There is no CSP header yet. The user list is fixed at start-up.

## Tests

`pytest` covers the service, the auth rules (hashing, lockout, CSRF, redirects, roles), the simulator (every scenario must be caught by its own detector) and the tools. Tests lower the scrypt cost so the suite stays fast.
