"""Authentication building blocks: password hashing, the user store, CSRF tokens and
the login guard that watches the login form for brute-force attacks.

Design notes
    * Passwords are never stored. We keep a salted scrypt hash (memory-hard, so
      guessing at scale is expensive). ``hashlib.scrypt`` is in the standard library,
      so there is no extra dependency.
    * Users live in our own ``HashTable``, the same structure the detectors use.
    * The login form is itself an attack surface. ``LoginGuard`` feeds every failed
      login to the project's own ``BruteForceDetector``; when it fires, the source IP
      is locked out and the alert is shown on the dashboard.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from flask import session

from cyber_detector.detect.alert import Alert
from cyber_detector.detect.sliding_window import BruteForceDetector
from cyber_detector.ds.hash_table import HashTable
from cyber_detector.event import Event, ip_to_int

SCRYPT_N = 2**14  # CPU/memory cost: about 16 MiB and tens of milliseconds per hash
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
MAX_PASSWORD_LENGTH = 256  # refuse absurd inputs instead of hashing them

ROLES = ("admin", "analyst")


# ---------------------------------------------------------------------- passwords
def hash_password(password: str, *, n: int = SCRYPT_N, salt: bytes | None = None) -> str:
    """Returns ``scrypt$n$r$p$salt$hash``. The parameters travel with the hash, so the
    cost can be raised later without breaking existing hashes."""
    salt = salt if salt is not None else os.urandom(SALT_BYTES)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"scrypt${n}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """True if ``password`` matches ``stored``. Malformed hashes simply fail."""
    try:
        scheme, n, r, p, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(hash_hex)
        digest = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    # compare_digest takes the same time wherever the first difference is,
    # so response timing leaks nothing about the hash.
    return hmac.compare_digest(digest, expected)


# ---------------------------------------------------------------------- user store
@dataclass(frozen=True, slots=True)
class User:
    username: str
    password_hash: str
    role: str


class UserStore:
    def __init__(self, cost: int = SCRYPT_N) -> None:
        self._cost = cost
        self._users: HashTable[str, User] = HashTable()
        # Verified against when the username does not exist, so "unknown user" costs the
        # same time as "wrong password" and timing does not reveal which usernames exist.
        self._dummy_hash = hash_password(secrets.token_hex(16), n=cost)

    @staticmethod
    def _key(username: str) -> str:
        return username.strip().lower()

    def add(self, username: str, password: str, role: str) -> User:
        key = self._key(username)
        if not key:
            raise ValueError("username must not be empty")
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        if key in self._users:
            raise ValueError(f"user already exists: {key}")
        user = User(key, hash_password(password, n=self._cost), role)
        self._users[key] = user
        return user

    def get(self, username: str) -> User | None:
        return self._users.get(self._key(username), None)

    def authenticate(self, username: str, password: str) -> User | None:
        user = self.get(username)
        stored = user.password_hash if user else self._dummy_hash
        if len(password) > MAX_PASSWORD_LENGTH:
            return None
        ok = verify_password(password, stored)
        return user if (user is not None and ok) else None

    def __len__(self) -> int:
        return len(self._users)


# ---------------------------------------------------------------------- CSRF
def csrf_token() -> str:
    """The session's CSRF token, created on first use.

    CSRF (cross-site request forgery): another site makes the browser send a request
    to ours with the user's cookie attached. A secret token that only our own pages
    know, required on every state-changing request, stops that."""
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def valid_csrf(submitted: str | None) -> bool:
    expected = session.get("csrf")
    return bool(expected and submitted) and hmac.compare_digest(expected, submitted)


# ---------------------------------------------------------------------- login guard
def normalize_ip(remote_addr: str | None) -> str:
    """Maps a client address to the IPv4 form the detectors expect.

    IPv6 clients (other than loopback) share one bucket, which is a known limitation
    of this demo: the core data structures only understand IPv4."""
    if remote_addr:
        try:
            ip_to_int(remote_addr)
            return remote_addr
        except ValueError:
            if remote_addr == "::1":
                return "127.0.0.1"
    return "0.0.0.0"


class LoginGuard:
    """Counts failed logins per IP with the project's own detector and locks out
    sources that trip it.

    Timing uses the wall clock (``clock``): "5 failures in 60 seconds" means real
    seconds here, unlike the log replay, which runs on its own faster clock.
    """

    def __init__(
        self,
        max_failures: int = 5,
        window_sec: float = 60.0,
        lock_sec: float = 300.0,
        clock: Callable[[], float] = time.time,
        on_alert: Callable[[Alert, float], None] | None = None,
    ) -> None:
        # The detector fires when failures EXCEED max_fails, so allow one fewer.
        self._detector = BruteForceDetector(window_sec=window_sec, max_fails=max_failures - 1)
        self._locked_until: HashTable[str, float] = HashTable()
        self._lock_sec = lock_sec
        self._clock = clock
        self._on_alert = on_alert
        self._mutex = threading.Lock()

    def retry_after(self, ip: str) -> int:
        """Seconds until ``ip`` may try again, or 0 if it is not locked."""
        with self._mutex:
            remaining = self._locked_until.get(ip, 0.0) - self._clock()
            if remaining <= 0:
                if ip in self._locked_until:
                    del self._locked_until[ip]
                return 0
            return math.ceil(remaining)

    def record_failure(self, ip: str) -> bool:
        """Registers a failed login. Returns True if this failure locked the IP."""
        now = self._clock()
        event = Event(now, ip, "127.0.0.1", 80, "HTTP", "POST /login", "FAIL")
        with self._mutex:
            alerts = self._detector.process(event)
            if alerts:
                self._locked_until[ip] = now + self._lock_sec
        for alert in alerts:
            if self._on_alert is not None:
                self._on_alert(alert, now)
        return bool(alerts)
