"""Engagement storage: master key, token derivation and the encrypted vault.

Layout of one engagement (``$SAYNO_HOME/engagements/<name>/``)::

    master.key   32 random bytes, hex, mode 0600
    scope.toml   what must be censored (see examples/scope.example.toml)
    vault.db     SQLite: token -> encrypted original
    audit.log    JSON lines with counts only, never values

Deleting the engagement directory (or only ``master.key``) crypto-shreds every
mapping: tokens can no longer be resolved or recomputed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def sayno_home() -> Path:
    return Path(os.environ.get("SAYNO_HOME", Path.home() / ".sayno")).expanduser()


def engagement_dir(name: str, home: Path | None = None) -> Path:
    if not NAME_RE.match(name or ""):
        raise ValueError(
            "Engagement names use lowercase letters, digits, '-' and '_' (max 64 characters)."
        )
    return (home or sayno_home()) / "engagements" / name


class Keys:
    """Keys derived from the engagement master key."""

    def __init__(self, master: bytes):
        if len(master) < 32:
            raise ValueError("master key must be at least 32 bytes")
        self._token_key = hmac.new(master, b"sayno/token/v1", hashlib.sha256).digest()
        enc = hmac.new(master, b"sayno/vault/v1", hashlib.sha256).digest()
        self.fernet = Fernet(base64.urlsafe_b64encode(enc))

    def digest(self, kind: str, value: str, salt: int = 0) -> str:
        msg = f"{kind}\x00{salt}\x00{value}".encode("utf-8")
        return hmac.new(self._token_key, msg, hashlib.sha256).hexdigest()


def load_master_key(path: Path) -> bytes:
    raw = path.read_text(encoding="ascii").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"{path} is not a hex key") from exc
    return key


def create_master_key(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(secrets.token_hex(32) + "\n")


class Vault:
    """Thread-safe token store. Originals are Fernet-encrypted at rest."""

    def __init__(self, db_path: Path, keys: Keys):
        self.keys = keys
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tokens ("
            " token TEXT PRIMARY KEY,"
            " kind TEXT NOT NULL,"
            " fingerprint TEXT NOT NULL UNIQUE,"
            " value BLOB NOT NULL,"
            " created REAL NOT NULL)"
        )
        self._db.commit()
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass
        self._by_token: dict[str, str] = {}
        self._by_fp: dict[str, str] = {}

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def fingerprint(self, kind: str, value: str) -> str:
        return self.keys.digest(f"fp:{kind}", value)

    def lookup_fp(self, fingerprint: str) -> str | None:
        with self._lock:
            if fingerprint in self._by_fp:
                return self._by_fp[fingerprint]
            row = self._db.execute(
                "SELECT token FROM tokens WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            if row:
                self._by_fp[fingerprint] = row[0]
                return row[0]
            return None

    def token_exists(self, token: str) -> bool:
        with self._lock:
            if token in self._by_token:
                return True
            row = self._db.execute("SELECT 1 FROM tokens WHERE token = ?", (token,)).fetchone()
            return row is not None

    def put(self, token: str, kind: str, fingerprint: str, value: str) -> None:
        with self._lock:
            enc = self.keys.fernet.encrypt(value.encode("utf-8"))
            self._db.execute(
                "INSERT OR IGNORE INTO tokens(token, kind, fingerprint, value, created)"
                " VALUES (?, ?, ?, ?, ?)",
                (token, kind, fingerprint, enc, time.time()),
            )
            self._db.commit()
            self._by_token[token] = value
            self._by_fp[fingerprint] = token

    def resolve(self, token: str) -> str | None:
        with self._lock:
            if token in self._by_token:
                return self._by_token[token]
            row = self._db.execute("SELECT value FROM tokens WHERE token = ?", (token,)).fetchone()
            if not row:
                return None
            try:
                value = self.keys.fernet.decrypt(row[0]).decode("utf-8")
            except InvalidToken:
                return None
            self._by_token[token] = value
            return value

    def stats(self) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute("SELECT kind, COUNT(*) FROM tokens GROUP BY kind").fetchall()
            return {k: n for k, n in rows}
