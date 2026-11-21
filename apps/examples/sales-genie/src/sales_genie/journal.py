"""Private SQLite business-operation journal. It stores hashes and outcomes, never email/tokens."""

import hashlib
import json
import os
import sqlite3
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

from .errors import FlowError

Outcome = Literal["succeeded", "rejected", "unknown"]


def fingerprint(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class Journal:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(descriptor)
        os.chmod(path, 0o600)
        with self.connection() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, 1}:
                raise FlowError("invalid_request", 503)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS operations (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, session TEXT NOT NULL,
                conversation TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('draft','send')),
                digest TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN
                  ('planned','approved','dispatching','succeeded','rejected','unknown','cancelled')),
                expires REAL NOT NULL, created REAL NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            )""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS uncertain_owner ON operations(owner,digest,status)"
            )
            # A crash may follow an accepted provider write; preserve uncertainty.
            db.execute("UPDATE operations SET status='unknown' WHERE status='dispatching'")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=2, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    def review(
        self,
        operation: str,
        *,
        owner: str,
        session: str,
        conversation: str,
        kind: str,
        digest: str,
        expires: float,
    ) -> None:
        if kind not in {"draft", "send"} or expires <= time.time():
            raise FlowError("review_expired")
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # Keep outcome evidence for 30 days; cap the single-process example's storage.
                db.execute("DELETE FROM operations WHERE created<?", (time.time() - 30 * 86400,))
                row = db.execute("SELECT * FROM operations WHERE id=?", (operation,)).fetchone()
                if row:
                    expected = (owner, session, conversation, kind, digest)
                    if (
                        tuple(
                            row[key]
                            for key in ("owner", "session", "conversation", "kind", "digest")
                        )
                        != expected
                    ):
                        raise FlowError("review_expired")
                    if row["expires"] <= time.time() or row["status"] not in {
                        "planned",
                        "approved",
                    }:
                        raise FlowError("review_expired")
                else:
                    unresolved = db.execute(
                        "SELECT 1 FROM operations WHERE owner=? AND digest=? AND status='unknown' "
                        "AND NOT acknowledged LIMIT 1",
                        (owner, digest),
                    ).fetchone()
                    if unresolved:
                        raise FlowError("write_uncertain")
                    if db.execute("SELECT count(*) FROM operations").fetchone()[0] >= 10000:
                        raise FlowError("capacity", 503)
                    db.execute(
                        "INSERT INTO operations(id,owner,session,conversation,kind,digest,"
                        "status,expires,created) "
                        "VALUES(?,?,?,?,?,?,'planned',?,?)",
                        (
                            operation,
                            owner,
                            session,
                            conversation,
                            kind,
                            digest,
                            expires,
                            time.time(),
                        ),
                    )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def approve(
        self, operation: str, *, owner: str, session: str, conversation: str, digest: str
    ) -> None:
        with self.connection() as db:
            changed = db.execute(
                "UPDATE operations SET status='approved' WHERE id=? AND owner=? AND session=? "
                "AND conversation=? AND digest=? AND status='planned' AND expires>?",
                (operation, owner, session, conversation, digest, time.time()),
            ).rowcount
            if changed != 1:
                raise FlowError("review_expired")

    def admit(
        self, operation: str, *, owner: str, session: str, conversation: str, digest: str
    ) -> None:
        with self.connection() as db:
            changed = db.execute(
                "UPDATE operations SET status='dispatching' WHERE id=? AND owner=? AND session=? "
                "AND conversation=? AND digest=? AND status='approved' AND expires>?",
                (operation, owner, session, conversation, digest, time.time()),
            ).rowcount
            if changed != 1:
                raise FlowError("review_expired")

    def finish(self, operation: str, outcome: Outcome) -> None:
        with self.connection() as db:
            db.execute(
                "UPDATE operations SET status=? WHERE id=? AND status='dispatching'",
                (outcome, operation),
            )

    def cancel(self, operation: str) -> None:
        with self.connection() as db:
            db.execute(
                "UPDATE operations SET status='cancelled' WHERE id=? "
                "AND status IN ('planned','approved')",
                (operation,),
            )

    def unknown(self, owner: str) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT id,kind,created FROM operations WHERE owner=? AND status='unknown' "
                "AND NOT acknowledged ORDER BY created DESC LIMIT 20",
                (owner,),
            ).fetchall()
            return [dict(row) for row in rows]

    def acknowledge(self, operation: str, owner: str) -> None:
        with self.connection() as db:
            if (
                db.execute(
                    "UPDATE operations SET acknowledged=1 WHERE id=? AND owner=? "
                    "AND status='unknown'",
                    (operation, owner),
                ).rowcount
                != 1
            ):
                raise FlowError("invalid_request")
