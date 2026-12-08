"""Owner-local challenges and boot keys for S3 peers enrolled by Nitro policy."""

import hashlib
import json
import math
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing, contextmanager
from contextvars import ContextVar
from pathlib import Path

import syft_crypto_python as syc

from syft.sync.peers.exceptions import SyftPeerNotReadyError
from syft.sync.messages.proposed_filechange import ProposedFileChangesMessage

CHALLENGE_LIFETIME_SECONDS = 120
MAX_RELEASE_LIFETIME_SECONDS = 300
NITRO_STATE_VERSION = 2
# The delivery view and the RDS catalog have different consumers. A plain
# sync client can finish the former while leaving the latter for RDS login.
RESET_DELIVERY_VIEW = 1
RESTORE_COLLECTION_GRANTS = 2


def boot_key_digest(bundle: dict) -> str:
    """Identify both public keys for one boot in its mailbox and recovery paths."""
    syc.SyftPublicKeyBundle.from_did_document(bundle)
    return hashlib.sha256(
        json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def needs_attestation(peer: str) -> SyftPeerNotReadyError:
    return SyftPeerNotReadyError(
        peer,
        f"No current verified Nitro boot keys for {peer}.",
        "Attest the enclave with its locally enrolled policy and retry.",
    )


class NitroPeerKeys:
    """Share verified bindings across local processes, independently of S3."""

    def __init__(
        self,
        path: Path,
        policies: dict[str, str],
        own_boot: str | None,
        check_enrollment: Callable[[str], None],
    ) -> None:
        self.path = path
        self.policies = policies
        self.own_boot = own_boot
        self.check_enrollment = check_enrollment
        self._publication: ContextVar[tuple[str, str, int] | None] = ContextVar(
            "syft_nitro_publication", default=None
        )
        self._revoking: ContextVar[tuple[str, str] | None] = ContextVar(
            "syft_nitro_revocation", default=None
        )
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > NITRO_STATE_VERSION:
                raise ValueError(f"Unsupported S3 Nitro enrollment version {version}")
            db.execute(
                "CREATE TABLE IF NOT EXISTS nitro_keys (peer TEXT PRIMARY KEY, "
                "policy TEXT, nonce BLOB, challenge_deadline REAL, bundle TEXT, "
                "boot TEXT, expires REAL, reset_view INTEGER NOT NULL DEFAULT 0)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS pending_nitro_shares (id TEXT PRIMARY KEY, "
                "peer TEXT NOT NULL, policy TEXT NOT NULL, dataset TEXT NOT NULL, encrypted BLOB NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS nitro_revocations "
                "(peer TEXT, boot TEXT, PRIMARY KEY(peer,boot))"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS nitro_submissions "
                "(path TEXT PRIMARY KEY, digest TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS nitro_submission_files "
                "(path TEXT PRIMARY KEY, job TEXT NOT NULL, digest TEXT NOT NULL, boot TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS nitro_grant_epochs (peer TEXT PRIMARY KEY, epoch INTEGER NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS nitro_regrants "
                "(peer TEXT, collection TEXT, epoch INTEGER, PRIMARY KEY(peer,collection))"
            )
            if version == 1:
                # V1 discarded completed revocations, so surviving local ACLs
                # cannot prove an explicit grant still belongs to this peer.
                db.execute(
                    "INSERT OR IGNORE INTO nitro_grant_epochs "
                    "SELECT peer,1 FROM nitro_keys"
                )
            db.execute(f"PRAGMA user_version = {NITRO_STATE_VERSION}")

    def begin(self, peer: str) -> bytes:
        """Issue one outstanding challenge per verifier and invalidate its past lease."""
        policy = self.policies[peer]
        nonce = secrets.token_bytes(32)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO nitro_keys(peer,policy,nonce,challenge_deadline,expires) "
                "VALUES (?,?,?,?,0) ON CONFLICT(peer) DO UPDATE SET "
                "policy=excluded.policy, nonce=excluded.nonce, "
                "challenge_deadline=excluded.challenge_deadline, expires=0",
                (peer, policy, nonce, time.time() + CHALLENGE_LIFETIME_SECONDS),
            )
        return nonce

    def accept(
        self, peer: str, challenge: bytes, bundle: dict, policy: str, expires_at: float
    ) -> None:
        """Consume the challenge once, after the external verifier appraises it."""
        now = time.time()
        if bundle.get("identity") != peer or self.policies[peer] != policy:
            raise ValueError("Verified Nitro handle or policy differs from enrollment")
        if not math.isfinite(expires_at) or expires_at <= now:
            raise ValueError("Nitro evidence has expired")
        boot = boot_key_digest(bundle)
        with closing(sqlite3.connect(self.path)) as db, db:
            changed = db.execute(
                "UPDATE nitro_keys SET nonce=NULL, bundle=?, expires=?, "
                "reset_view=CASE WHEN boot IS NOT NULL AND boot != ? THEN 1 ELSE reset_view END, boot=? "
                "WHERE peer=? AND policy=? AND nonce=? AND challenge_deadline>?",
                (
                    json.dumps(bundle),
                    min(expires_at, now + MAX_RELEASE_LIFETIME_SECONDS),
                    boot,
                    boot,
                    peer,
                    policy,
                    challenge,
                    now,
                ),
            )
            if changed.rowcount != 1:
                raise ValueError("Unknown, expired or already consumed Nitro challenge")

    def binding(self, peer: str) -> tuple[dict, str]:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT bundle,boot FROM nitro_keys WHERE peer=? AND policy=? AND expires>? "
                "AND NOT EXISTS (SELECT 1 FROM nitro_revocations r WHERE "
                "r.peer=nitro_keys.peer AND r.boot=nitro_keys.boot)",
                (peer, self.policies[peer], time.time()),
            ).fetchone()
        if row is None:
            raise needs_attestation(peer)
        active = self._publication.get()
        if active and active[0] == peer and active[1] != row[1]:
            raise needs_attestation(peer)
        return json.loads(row[0]), row[1]

    def boot(self, peer: str) -> str | None:
        retiring = self._revoking.get()
        if retiring and retiring[0] == peer:
            return retiring[1]
        return self.binding(peer)[1] if peer in self.policies else self.own_boot

    def last_attested_boot(self, peer: str) -> str | None:
        """Identify an owner's cached review while offline. Sending still requires a lease."""
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT boot FROM nitro_keys WHERE peer=? AND policy=?",
                (peer, self.policies[peer]),
            ).fetchone()
        return row[0] if row else None

    def revoke(self, peer: str) -> None:
        """Withhold the key immediately, including while its S3 mailbox is offline."""
        with closing(sqlite3.connect(self.path)) as db, db:
            self._invalidate_collection_grants(db, peer)
            db.execute("DELETE FROM pending_nitro_shares WHERE peer=?", (peer,))
            db.execute(
                "INSERT OR IGNORE INTO nitro_revocations "
                "SELECT peer,boot FROM nitro_keys WHERE peer=? AND boot IS NOT NULL",
                (peer,),
            )
            db.execute(
                "UPDATE nitro_keys SET expires=0, nonce=NULL WHERE peer=?", (peer,)
            )

    def pending_revocations(self, peer: str) -> list[str]:
        with closing(sqlite3.connect(self.path)) as db:
            return [
                row[0]
                for row in db.execute(
                    "SELECT boot FROM nitro_revocations WHERE peer=?", (peer,)
                )
            ]

    @contextmanager
    def revoking(self, peer: str, boot: str) -> Iterator[None]:
        """Select an old mailbox solely to publish its signed withdrawal."""
        token = self._revoking.set((peer, boot))
        try:
            yield
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute(
                    "DELETE FROM nitro_revocations WHERE peer=? AND boot=?",
                    (peer, boot),
                )
        finally:
            self._revoking.reset(token)

    def reset_stage(self, peer: str) -> int:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT reset_view FROM nitro_keys WHERE peer=?", (peer,)
            ).fetchone()
        return row[0] if row else 0

    def mark_view_reset(self, peer: str, boot: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE nitro_keys SET reset_view=? WHERE peer=? AND boot=? AND reset_view=?",
                (RESTORE_COLLECTION_GRANTS, peer, boot, RESET_DELIVERY_VIEW),
            )

    @staticmethod
    def _invalidate_collection_grants(db: sqlite3.Connection, peer: str) -> None:
        db.execute(
            "INSERT INTO nitro_grant_epochs VALUES (?,1) ON CONFLICT(peer) "
            "DO UPDATE SET epoch=epoch+1",
            (peer,),
        )
        db.execute("DELETE FROM nitro_regrants WHERE peer=?", (peer,))

    def invalidate_collection_grants(self, peer: str) -> None:
        """A peer withdrawal retires its existing explicit dataset grants."""
        with closing(sqlite3.connect(self.path)) as db, db:
            self._invalidate_collection_grants(db, peer)

    def grant_epoch(self, peer: str) -> int:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT epoch FROM nitro_grant_epochs WHERE peer=?", (peer,)
            ).fetchone()
        return row[0] if row else 0

    def record_collection_grant(self, peer: str, collection: str, epoch: int) -> None:
        """Keep an owner's new grant only if no revocation raced its publication."""
        if epoch:
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute(
                    "INSERT OR REPLACE INTO nitro_regrants SELECT peer,?,epoch "
                    "FROM nitro_grant_epochs WHERE peer=? AND epoch=?",
                    (collection, peer, epoch),
                )

    def may_restore_explicit_grant(self, peer: str, collection: str) -> bool:
        """After withdrawal only an explicit grant made in the new epoch carries forward."""
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT 1 FROM nitro_grant_epochs AS e WHERE e.peer=? AND NOT EXISTS "
                "(SELECT 1 FROM nitro_regrants AS g WHERE g.peer=e.peer AND "
                "g.epoch=e.epoch AND g.collection=?)",
                (peer, collection),
            ).fetchone()
        return row is None

    def finish_reset(self, peer: str, boot: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE nitro_keys SET reset_view=0 WHERE peer=? AND boot=?",
                (peer, boot),
            )

    @contextmanager
    def publishing_to(self, peer: str) -> Iterator[None]:
        if peer not in self.policies:
            yield
            return
        active = self._publication.get()
        if active and active[0] == peer:
            self.check_publication(peer)
            yield
            self.check_publication(peer)
            return
        token = self._publication.set(
            (peer, self.binding(peer)[1], self.grant_epoch(peer))
        )
        try:
            yield
            self.check_publication(peer)
        finally:
            self._publication.reset(token)

    def check_publication(self, peer: str) -> None:
        if peer in self.policies:
            self.check_enrollment(peer)
            if self._publication.get() != (
                peer,
                self.binding(peer)[1],
                self.grant_epoch(peer),
            ):
                raise needs_attestation(peer)

    def before_put_attempt(self, **_kwargs: object) -> None:
        """Recheck the prepared envelope on every SDK HTTP attempt, including retries."""
        publication = self._publication.get()
        if publication is not None:
            self.check_publication(publication[0])

    def save_share(
        self, peer: str, dataset: str, message_id: str, encrypted: bytes
    ) -> None:
        """Commit an owner-encrypted snapshot before the first publication attempt."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO pending_nitro_shares VALUES (?,?,?,?,?)",
                (message_id, peer, self.policies[peer], dataset, encrypted),
            )

    def pending_shares(self, peer: str) -> Iterator[tuple[str, bytes]]:
        """Read one pending snapshot at a time, in the order the owner shared it."""
        with closing(sqlite3.connect(self.path)) as db:
            cursor = 0
            while True:
                row = db.execute(
                    "SELECT rowid,id,encrypted FROM pending_nitro_shares WHERE peer=? "
                    "AND policy=? AND rowid>? ORDER BY rowid LIMIT 1",
                    (peer, self.policies[peer], cursor),
                ).fetchone()
                if row is None:
                    return
                cursor, message_id, encrypted = row
                yield message_id, encrypted

    def finish_share(self, message_id: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM pending_nitro_shares WHERE id=?", (message_id,))

    def record_submission(
        self, path: str, digest: str, files: Iterable[tuple[str, str]]
    ) -> None:
        """Retain which exact submission the researcher sent on each boot."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO nitro_submissions VALUES (?,?)",
                (path, digest),
            )
            db.executemany(
                "INSERT INTO nitro_submission_files VALUES (?,?,?,NULL)",
                ((name, path, file_digest) for name, file_digest in files),
            )

    def submitted_on_boot(self, path: str, digest: str, boot: str) -> bool:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT digest FROM nitro_submissions WHERE path=?", (path,)
            ).fetchone()
            if row is None or row[0] != digest:
                raise ValueError(
                    "Pending job differs from the researcher's retained submission"
                )
            return (
                db.execute(
                    "SELECT 1 FROM nitro_submission_files WHERE job=? AND boot IS NOT ? LIMIT 1",
                    (path, boot),
                ).fetchone()
                is None
            )

    @contextmanager
    def sending_proposal(
        self, peer: str, message: ProposedFileChangesMessage
    ) -> Iterator[None]:
        """Check queued submission bytes and remember which guest received each file."""
        with self.publishing_to(peer), closing(sqlite3.connect(self.path)) as db:
            boot = self.boot(peer)
            delivered = []
            for change in message.proposed_file_changes:
                path = str(Path(peer) / change.path_in_datasite)
                row = db.execute(
                    "SELECT digest,boot FROM nitro_submission_files WHERE path=?",
                    (path,),
                ).fetchone()
                if row and row[1] != boot:
                    if row[0] != change.new_hash:
                        raise ValueError(f"Queued submission file changed: {path}")
                    change.old_hash = None
                    delivered.append((boot, path))
            yield
            self.check_publication(peer)
            with db:
                db.executemany(
                    "UPDATE nitro_submission_files SET boot=? WHERE path=?", delivered
                )

    def cancel_peer_shares(self, peer: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM pending_nitro_shares WHERE peer=?", (peer,))

    def cancel_dataset_shares(self, dataset: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM pending_nitro_shares WHERE dataset=?", (dataset,))

    def forget(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM pending_nitro_shares")
            db.execute("DELETE FROM nitro_keys")
            db.execute("DELETE FROM nitro_revocations")
            db.execute("DELETE FROM nitro_submissions")
            db.execute("DELETE FROM nitro_submission_files")
            db.execute("DELETE FROM nitro_grant_epochs")
            db.execute("DELETE FROM nitro_regrants")
