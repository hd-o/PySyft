"""Keep the latest signed peer decisions outside the collaboration bucket."""

import sqlite3
from contextlib import closing
from pathlib import Path

from syft.sync.connections.s3.storage import S3Conflict


class TrustedDecisions:
    """One current encrypted session per enrolled peer, committed before publication."""

    def __init__(self, roster: Path, bucket: str, email: str, fingerprint: str) -> None:
        folder = roster.parent / ".syft-s3-enrollment" / bucket / email
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = folder / f"{fingerprint}.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS decisions "
                "(peer TEXT PRIMARY KEY, generation INTEGER NOT NULL, encrypted BLOB NOT NULL)"
            )

    def read(self, peer: str) -> tuple[int, bytes] | None:
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(
                "SELECT generation, encrypted FROM decisions WHERE peer = ?", (peer,)
            ).fetchone()

    def save(self, peer: str, previous: int, encrypted: bytes) -> int:
        with closing(sqlite3.connect(self.path)) as db, db:
            if previous:
                changed = db.execute(
                    "UPDATE decisions SET generation = generation + 1, encrypted = ? "
                    "WHERE peer = ? AND generation = ?",
                    (encrypted, peer, previous),
                )
            else:
                changed = db.execute(
                    "INSERT OR IGNORE INTO decisions VALUES (?, 1, ?)",
                    (peer, encrypted),
                )
            if changed.rowcount != 1:
                raise S3Conflict("Another process changed the local peer decision")
        return previous + 1

    def forget(self) -> None:
        """Invalidate all local approvals when this participant deletes the datasite."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM decisions")
