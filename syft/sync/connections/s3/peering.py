"""Authenticated, directional S3 peer requests and approval records."""

import base64
import hashlib
import json
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Literal

import syft_crypto_python as syc
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

from syft.sync.connections.protocols import PeeringConnection
from syft.sync.connections.s3.config import S3Roster
from syft.sync.connections.s3.nitro import NitroPeerKeys, boot_key_digest
from syft.sync.connections.s3.storage import S3Conflict, S3Storage
from syft.sync.connections.s3.trusted_decisions import TrustedDecisions
from syft.sync.peers.exceptions import SyftPeerNotReadyError
from syft.sync.peers.peer import PeerState
from syft.sync.peers.peer_store import PeerStore
from syft.sync.version.peer_info import PeerInfo

NONCE_BYTES = 32
SIGNATURE_CONTEXT = b"syft-s3-peering-v1\x00"


def signing_bytes(record: dict) -> bytes:
    return (
        SIGNATURE_CONTEXT
        + json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    )


class PeerRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    bucket: str
    sender: str
    recipient: str
    revision: int = Field(ge=1)
    kind: Literal["request", "approve", "confirm", "reject", "revoke", "close"]
    request: str = Field(pattern="^[a-f0-9]{64}$")
    challenge: str = Field(default="", pattern="^([a-f0-9]{64})?$")
    bundle: dict


class PeerSession(BaseModel):
    """One participant's encrypted approval decision and pending publication."""

    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    bucket: str
    owner: str
    peer: str
    peer_fingerprint: str
    retired_fingerprint: str = ""
    cleanup_pending: bool = False
    delete_mirror: bool = False
    state: PeerState = PeerState.REJECTED
    received_revision: int = 0
    request: str = ""
    challenge: str = ""
    peer_bundle: dict | None = None
    outgoing: PeerRecord | None = None
    pending_publication: bool = False
    _local_generation: int = PrivateAttr(default=0)

    @property
    def sent_revision(self) -> int:
        return self.outgoing.revision if self.outgoing else 0

    def can_restore_over(self, remote: "PeerSession") -> bool:
        """A trusted local decision may repair only an older copy of the same pair."""
        if (self.bucket, self.owner, self.peer) != (
            remote.bucket,
            remote.owner,
            remote.peer,
        ):
            return False
        if (
            self.sent_revision < remote.sent_revision
            or self.received_revision < remote.received_revision
        ):
            return False
        if (
            self.sent_revision > remote.sent_revision
            or self.received_revision > remote.received_revision
        ):
            return True
        return (
            self.state == remote.state
            and self.outgoing == remote.outgoing
            and self.peer_bundle == remote.peer_bundle
        )

    def without_current_proof(self) -> "PeerSession":
        """Keep the saved decision while withholding keys whose proof disappeared."""
        if self.state != PeerState.ACCEPTED:
            return self
        return self.model_copy(
            update={"state": PeerState.REJECTED, "peer_bundle": None}
        )


class S3PeeringConnection(PeeringConnection):
    def __init__(
        self,
        storage: S3Storage,
        roster: S3Roster,
        peer_store: PeerStore,
        roster_path: Path,
    ) -> None:
        if not peer_store.requires_encryption:
            raise ValueError("Application encryption is required for S3 storage")
        self.storage = storage
        self.roster = roster
        self.roster_path = roster_path
        self.peer_store = peer_store
        self.withdraw_collection_grants: Callable[[str, str], None] | None = None
        self.members = roster.aws_members
        self.revoked_with_grants: set[str] = set()
        self.deleted_datasites: set[str] = set()
        self.email = storage.email
        own_bundle = peer_store.get_public_bundle()
        own_pin = hashlib.sha256(
            bytes(peer_store.public_key.identity_key_bytes)
        ).hexdigest()
        self.decisions = TrustedDecisions(
            roster_path, storage.bucket, self.email, own_pin
        )
        own_boot = (
            boot_key_digest(own_bundle)
            if self.members[self.email].nitro_policy_sha256
            else None
        )
        policies = {
            m.id: m.nitro_policy_sha256
            for m in self.members.values()
            if m.id != self.email and m.nitro_policy_sha256
        }
        self.nitro = (
            NitroPeerKeys(
                self.decisions.path, policies, own_boot, self._check_enrollment
            )
            if policies or own_boot
            else None
        )
        storage.nitro = self.nitro
        if self.nitro:
            storage.client.meta.events.register(
                "before-send.s3.PutObject", self.nitro.before_put_attempt
            )
            peer_store.use_publication_guard(self.nitro.publishing_to)
        self._check_key(self.email, own_bundle)
        peer_store.use_authenticated_bundles(self.verified_bundle)

    def begin_nitro_attestation(self, peer: str) -> bytes:
        """Start an independent challenge against this endpoint's locally pinned policy."""
        self._check_enrollment(peer)
        if self.nitro is None or peer not in self.nitro.policies:
            raise ValueError(f"No trusted Nitro policy for {peer}")
        return self.nitro.begin(peer)

    def accept_nitro_attestation(
        self,
        peer: str,
        challenge: bytes,
        bundle: dict,
        policy_sha256: str,
        expires_at: float,
    ) -> None:
        """Install verified evidence only for the outstanding owner challenge."""
        self._check_enrollment(peer)
        if self.nitro is None or peer not in self.nitro.policies:
            raise ValueError(f"No trusted Nitro policy for {peer}")
        self.nitro.accept(peer, challenge, bundle, policy_sha256, expires_at)

    def _fingerprint(self, email: str) -> str:
        member = self.members[email]
        if member.key_fingerprint:
            return member.key_fingerprint
        return self.nitro.own_boot if email == self.email else self.nitro.boot(email)

    def _check_key(self, email: str, bundle: dict) -> bytes:
        identity = syc.SyftPublicKeyBundle.from_did_document(bundle).identity_key_bytes
        fingerprint = (
            boot_key_digest(bundle)
            if self.members[email].nitro_policy_sha256
            else hashlib.sha256(bytes(identity)).hexdigest()
        )
        if bundle.get("identity") != email or fingerprint != self._fingerprint(email):
            raise ValueError(f"Syft identity key does not match enrollment for {email}")
        return bytes(identity)

    def whoami(self) -> str:
        return self.email

    def _check_enrollment(self, peer: str) -> None:
        current = S3Roster.model_validate_json(
            self.roster_path.read_bytes()
        ).aws_members
        if (
            current.get(peer) != self.members.get(peer)
            or current.get(self.email) != self.members[self.email]
        ):
            raise ValueError("Local S3 enrollment changed; log in again before peering")
        if peer not in self.storage.peers:
            raise ValueError(f"No enrolled peer {peer}")

    def _decision_id(self, peer: str) -> str:
        if self.nitro and peer in self.nitro.policies:
            return f"{peer}/{self.nitro.boot(peer)}"
        return peer

    def _session_key(self, peer: str) -> str:
        self._check_enrollment(peer)
        return self.storage.member("owner", "registry", self._decision_id(peer))

    def _published_decision(self, peer: str) -> PeerRecord | None:
        data = self.storage.get_optional(
            self.storage.pair(self.email, peer, "peering", "decision")
        )
        return (
            PeerRecord.model_validate(self._verify(data, self.email, peer))
            if data
            else None
        )

    def _unapproved_session(
        self, peer: str, published: PeerRecord | None, remote: tuple[bytes, str] | None
    ) -> PeerSession:
        """Recover only sequence numbers when the endpoint lost its approval history."""
        session = PeerSession(
            bucket=self.storage.bucket,
            owner=self.email,
            peer=peer,
            peer_fingerprint=self._fingerprint(peer),
            outgoing=published,
        )
        if remote:
            recovery = self._read_session(remote[0], peer)
            session.received_revision = recovery.received_revision
            if recovery.sent_revision > session.sent_revision:
                session.outgoing = recovery.outgoing
        return session

    def _restore_mirror(
        self, session: PeerSession, encrypted: bytes, remote: tuple[bytes, str] | None
    ) -> str:
        etag = remote[1] if remote else None
        if remote and remote[0] == encrypted:
            return etag
        if remote and not session.can_restore_over(
            self._read_session(remote[0], session.peer)
        ):
            raise S3Conflict(
                "A conflicting peer decision exists on another endpoint. Restore its trusted enrollment or re-enroll."
            )
        return self.storage.put(
            self._session_key(session.peer),
            encrypted,
            if_match=etag,
            if_absent=etag is None,
        )

    def _retire_key(self, session: PeerSession, fingerprint: str, etag: str) -> str:
        self._withdraw_collections(session.peer, session.request)
        session.retired_fingerprint = session.peer_fingerprint
        session.peer_fingerprint = fingerprint
        session.state = PeerState.REJECTED
        session.cleanup_pending = True
        session.peer_bundle = None
        session.received_revision = 0
        session.request = ""
        session.challenge = ""
        session.pending_publication = False
        return self._save(session, etag)

    def _session(
        self, peer: str, *, withdrawing: bool = False
    ) -> tuple[PeerSession, str | None]:
        """Read the trusted decision and reconcile it with the signed S3 copies."""
        remote = self.storage.get_version(self._session_key(peer))
        published = self._published_decision(peer)
        trusted = self.decisions.read(self._decision_id(peer))
        etag = remote[1] if remote else None
        if trusted is None:
            return self._unapproved_session(peer, published, remote), etag
        generation, encrypted = trusted
        session = self._read_session(encrypted, peer)
        session._local_generation = generation
        if published and published.revision > session.sent_revision:
            raise S3Conflict(
                "A newer signed peer decision exists on another endpoint. Restore its trusted enrollment or re-enroll."
            )
        if (
            published
            and published.revision == session.sent_revision
            and published != session.outgoing
        ):
            raise S3Conflict("The published peer decision conflicts with this endpoint")
        if (
            published is None
            and not session.pending_publication
            and not withdrawing
            and session.state == PeerState.ACCEPTED
        ):
            return session.without_current_proof(), etag
        etag = self._restore_mirror(session, encrypted, remote)
        fingerprint = self._fingerprint(peer)
        if session.peer_fingerprint != fingerprint:
            etag = self._retire_key(session, fingerprint, etag)
        return session, etag

    def _read_session(self, encrypted: bytes, peer: str) -> PeerSession:
        session = PeerSession.model_validate_json(
            self.peer_store.decrypt_and_verify_for_self_if_needed(encrypted)
        )
        if (session.bucket, session.owner, session.peer) != (
            self.storage.bucket,
            self.email,
            peer,
        ):
            raise ValueError("S3 peer session belongs to another pair")
        return session

    def _save(self, session: PeerSession, etag: str | None) -> str:
        encrypted = self.peer_store.encrypt_for_self(session.model_dump_json().encode())
        session._local_generation = self.decisions.save(
            self._decision_id(session.peer), session._local_generation, encrypted
        )
        return self.storage.put(
            self._session_key(session.peer),
            encrypted,
            if_match=etag,
            if_absent=etag is None,
        )

    def _signed(self, payload: dict) -> bytes:
        signature = self.peer_store.sign_peering_record(signing_bytes(payload))
        return json.dumps(
            {"payload": payload, "signature": base64.b64encode(signature).decode()}
        ).encode()

    def _verify(self, data: bytes, sender: str, recipient: str) -> dict:
        signed = json.loads(data)
        payload = signed["payload"]
        if (payload["bucket"], payload["sender"], payload["recipient"]) != (
            self.storage.bucket,
            sender,
            recipient,
        ):
            raise ValueError(
                "S3 peering record belongs to another collaboration or pair"
            )
        key = self._check_key(sender, payload["bundle"])
        Ed25519PublicKey.from_public_bytes(key).verify(
            base64.b64decode(signed["signature"], validate=True), signing_bytes(payload)
        )
        return payload

    def _outgoing(self, session: PeerSession, kind: str) -> None:
        previous_revision = session.sent_revision
        session.outgoing = PeerRecord(
            bucket=self.storage.bucket,
            sender=self.email,
            recipient=session.peer,
            revision=previous_revision + 1,
            kind=kind,
            request=session.request,
            challenge=session.challenge,
            bundle=self.peer_store.get_public_bundle(),
        )
        session.pending_publication = True

    def _publish(self, session: PeerSession, etag: str) -> str:
        """Replay the committed decision after a crash without replacing a newer record."""
        record = session.outgoing
        key = self.storage.pair(self.email, session.peer, "peering", "decision")
        current = self.storage.get_version(key)
        revision = (
            self._verify(current[0], self.email, session.peer)["revision"]
            if current
            else 0
        )
        if (
            revision == record.revision
            and json.loads(current[0])["payload"] != record.model_dump()
        ):
            raise S3Conflict("Another writer published a different peer decision")
        if revision > record.revision:
            raise S3Conflict("A newer peer decision already exists")
        if revision < record.revision:
            self.storage.put(
                key,
                self._signed(record.model_dump()),
                if_match=current[1] if current else None,
                if_absent=current is None,
            )
        session.pending_publication = False
        return self._save(session, etag)

    def _receive(self, session: PeerSession, record: PeerRecord) -> None:
        """Apply a newer authenticated decision from the other direction."""
        if record.kind == "request":
            if session.state == PeerState.REQUESTED_BY_ME and self.email < session.peer:
                return
            session.state = PeerState.REQUESTED_BY_PEER
            session.request = record.request
            session.challenge = ""
            session.peer_bundle = None
            return
        if record.request != session.request:
            return
        if record.kind in ("reject", "revoke", "close"):
            if record.kind == "close" and session.state == PeerState.ACCEPTED:
                session.delete_mirror = True
            session.state = PeerState.REJECTED
            session.peer_bundle = None
        elif (
            record.kind == "approve"
            and session.state == PeerState.REQUESTED_BY_ME
            and record.challenge
        ):
            session.challenge = record.challenge
            session.peer_bundle = record.bundle
            session.state = PeerState.ACCEPTED
            self._outgoing(session, "confirm")
        elif record.kind == "confirm" and session.state == PeerState.REQUESTED_BY_PEER:
            if session.challenge and secrets.compare_digest(
                record.challenge, session.challenge
            ):
                session.peer_bundle = record.bundle
                session.state = PeerState.ACCEPTED

    def _refresh(self, peer: str) -> tuple[PeerSession, str | None]:
        if self.nitro and peer in self.nitro.policies:
            self._publish_nitro_revocations(peer)
        session, etag = self._session(peer)
        if session.pending_publication:
            etag = self._publish(session, etag)
        incoming = self.storage.pair(peer, self.email, "peering", "decision")
        data = self.storage.get_optional(incoming)
        if data is None:
            return session.without_current_proof(), etag
        if session.retired_fingerprint:
            bundle = json.loads(data)["payload"]["bundle"]
            public_key = syc.SyftPublicKeyBundle.from_did_document(
                bundle
            ).identity_key_bytes
            if (
                hashlib.sha256(bytes(public_key)).hexdigest()
                == session.retired_fingerprint
            ):
                return session.without_current_proof(), etag
        payload = self._verify(data, peer, self.email)
        record = PeerRecord.model_validate(payload)
        if record.revision < session.received_revision:
            return session.without_current_proof(), etag
        if record.revision > session.received_revision:
            was_approved = session.state == PeerState.ACCEPTED
            previous_request = session.request
            self._receive(session, record)
            if was_approved and session.state != PeerState.ACCEPTED:
                self._withdraw_collections(peer, previous_request)
                session.cleanup_pending = True
            session.received_revision = record.revision
            etag = self._save(session, etag)
            if session.pending_publication:
                etag = self._publish(session, etag)
        if session.peer_bundle is not None:
            self._check_key(peer, session.peer_bundle)
        return session, etag

    def _decide(self, peer: str, kind: str) -> None:
        session, etag = (
            self._session(peer, withdrawing=True)
            if kind == "revoke"
            else self._refresh(peer)
        )
        if session.pending_publication:
            etag = self._publish(session, etag)
        if (
            kind in ("revoke", "reject")
            and session.state == PeerState.REJECTED
            and session.outgoing is not None
            and session.outgoing.kind == kind
        ):
            return
        if kind == "request" and session.state == PeerState.REQUESTED_BY_PEER:
            kind = "approve"
        if kind == "request":
            if session.state in (PeerState.REQUESTED_BY_ME, PeerState.ACCEPTED):
                return
            session.request = secrets.token_hex(NONCE_BYTES)
            session.challenge = ""
            session.state = PeerState.REQUESTED_BY_ME
        elif kind == "approve":
            if session.state == PeerState.ACCEPTED or (
                session.state == PeerState.REQUESTED_BY_PEER and session.challenge
            ):
                return
            if session.state != PeerState.REQUESTED_BY_PEER:
                raise ValueError(f"No pending peer request from {peer}")
            session.challenge = secrets.token_hex(NONCE_BYTES)
        else:
            required = (
                PeerState.ACCEPTED if kind == "revoke" else PeerState.REQUESTED_BY_PEER
            )
            if session.state != required:
                raise ValueError(
                    f"Cannot {kind} peer {peer} in state {session.state.value}"
                )
            session.cleanup_pending = session.cleanup_pending or kind == "revoke"
            if kind == "revoke":
                self._withdraw_collections(peer, session.request)
            session.state = PeerState.REJECTED
            session.peer_bundle = None
        self._outgoing(session, kind)
        etag = self._save(session, etag)
        self._publish(session, etag)

    def open_channels(self, peer: str) -> None:
        self._decide(peer, "request")

    def approve_request(self, peer: str) -> None:
        self._decide(peer, "approve")

    def reject_request(self, peer: str) -> None:
        if self.nitro and peer in self.nitro.policies:
            self.nitro.cancel_peer_shares(peer)
        self._decide(peer, "reject")

    def revoke_peer(self, peer: str) -> None:
        if self.nitro and peer in self.nitro.policies:
            self.nitro.revoke(peer)
            self._publish_nitro_revocations(peer)
            return
        self._decide(peer, "revoke")

    def _publish_nitro_revocations(self, peer: str) -> None:
        for boot in self.nitro.pending_revocations(peer):
            with self.nitro.revoking(peer, boot):
                session, etag = self._session(peer, withdrawing=True)
                if session.state != PeerState.REJECTED:
                    self._withdraw_collections(peer, session.request)
                    self._outgoing(session, "revoke")
                    session.state = PeerState.REJECTED
                    session.peer_bundle = None
                    session.cleanup_pending = True
                    etag = self._save(session, etag)
                if session.pending_publication:
                    self._publish(session, etag)

    def _withdraw_collections(self, peer: str, request: str) -> None:
        if self.withdraw_collection_grants is not None and request:
            self.withdraw_collection_grants(peer, request)

    def current_approval(self, peer: str) -> str | None:
        """Return the fresh request nonce that established the current approval."""
        session, _ = self._refresh(peer)
        if session.state == PeerState.ACCEPTED:
            return session.request
        return None

    def verified_bundle(self, peer: str) -> dict | None:
        """Read the latest approval before using the enrolled key to release data."""
        session, _ = self._refresh(peer)
        return session.peer_bundle if session.state == PeerState.ACCEPTED else None

    def is_approved(self, peer: str) -> bool:
        """Check both directions before publishing a shared copy."""
        return self.verified_bundle(peer) is not None

    def read_peer_registry(self, force_download: bool = False) -> dict:
        registry = {}
        self.revoked_with_grants.clear()
        self.deleted_datasites.clear()
        for peer in self.storage.peers:
            try:
                session, etag = self._refresh(peer)
            except SyftPeerNotReadyError:
                continue
            if (
                self.nitro
                and peer in self.nitro.policies
                and self.nitro.reset_needed(peer)
            ):
                self.revoked_with_grants.add(peer)
            if session.cleanup_pending:
                self.revoked_with_grants.add(peer)
            if session.delete_mirror:
                self.deleted_datasites.add(peer)
            if etag is not None:
                registry[peer] = {
                    "state": session.state.value,
                    "public_encryption_bundle": session.peer_bundle,
                }
        return registry

    def prepare_deletion_notices(self) -> dict[str, bytes]:
        """Sign each approved peer's closure before deleting the participant's state."""
        notices = {}
        for peer in self.storage.peers:
            try:
                session, etag = self._refresh(peer)
            except SyftPeerNotReadyError:
                continue
            if session.state == PeerState.ACCEPTED:
                self._withdraw_collections(peer, session.request)
                self._outgoing(session, "close")
                session.state = PeerState.REJECTED
                session.peer_bundle = None
                self._save(session, etag)
            if session.outgoing and session.outgoing.kind == "close":
                key = self.storage.pair(self.email, peer, "peering", "decision")
                notices[key] = self._signed(session.outgoing.model_dump())
        return notices

    def finish_deletion(self, notices: dict[str, bytes]) -> None:
        """Publish only signed closures and discard the old local approvals."""
        for key, notice in notices.items():
            try:
                self.storage.put(key, notice, if_absent=True)
            except S3Conflict:
                if self.storage.get(key) != notice:
                    raise
        self.decisions.forget()
        if self.nitro:
            self.nitro.forget()

    def mark_mirror_deleted(self, peer: str) -> None:
        session, etag = self._session(peer)
        session.delete_mirror = False
        self._save(session, etag)

    def mark_grants_withdrawn(self, peer: str) -> None:
        """Finish a revocation after remote collection cleanup succeeded."""
        session, etag = self._session(peer)
        if session.cleanup_pending:
            session.cleanup_pending = False
            self._save(session, etag)
        if self.nitro and peer in self.nitro.policies:
            self.nitro.finish_reset(peer, self.nitro.boot(peer))

    def incoming_peer_requests(self) -> list[str]:
        return [
            p
            for p, entry in self.read_peer_registry().items()
            if entry["state"] == PeerState.REQUESTED_BY_PEER
        ]

    def update_cache_from_changes_feed(self) -> None:
        pass

    def update_peer_registry(
        self, peer: str, state: str, public_encryption_bundle: dict | None = None
    ) -> None:
        raise ValueError("Use authenticated peering decisions to change an S3 peer")

    def publish_key_bundle(self, peer: str, bundle_json: str) -> None:
        if (
            json.loads(bundle_json)["public_encryption_bundle"]
            != self.peer_store.get_public_bundle()
        ):
            raise ValueError(
                "An S3 client can publish only its enrolled local key bundle"
            )

    def grant_key_bundle_read(self, peer: str) -> None:
        self._session_key(peer)

    def read_own_key_bundle(self, peer: str) -> str | None:
        session, _ = self._session(peer)
        if session.outgoing is not None:
            return json.dumps({"public_encryption_bundle": session.outgoing.bundle})
        return None

    def read_peer_key_bundle(self, peer: str) -> str | None:
        session, _ = self._refresh(peer)
        if session.peer_bundle is not None:
            return json.dumps({"public_encryption_bundle": session.peer_bundle})
        return None

    def publish_peer_info(self, peer_info: PeerInfo) -> None:
        key = self.storage.member("owner", "version")
        previous = self.storage.get_version(key)
        serialized = peer_info.to_json().encode()
        if (
            previous is None
            or self.peer_store.decrypt_and_verify_for_self_if_needed(previous[0])
            != serialized
        ):
            self.storage.put(
                key,
                self.peer_store.encrypt_for_self(serialized),
                if_match=previous[1] if previous else None,
                if_absent=previous is None,
            )
        for peer in self.storage.peers:
            try:
                session, _ = self._session(peer)
            except SyftPeerNotReadyError:
                continue
            if session.state != PeerState.REJECTED:
                self.grant_peer_info_read(peer, peer_info)

    def read_own_peer_info(self) -> PeerInfo | None:
        data = self.storage.get_optional(self.storage.member("owner", "version"))
        return (
            PeerInfo.from_json(
                self.peer_store.decrypt_and_verify_for_self_if_needed(data).decode()
            )
            if data
            else None
        )

    def read_peer_info(self, peer: str) -> PeerInfo | None:
        data = self.storage.get_optional(
            self.storage.pair(peer, self.email, "peering", "version")
        )
        if not data:
            return None
        payload = self._verify(data, peer, self.email)
        return PeerInfo.from_json(payload["peer_info"])

    def grant_peer_info_read(self, peer: str, peer_info: PeerInfo) -> None:
        payload = {
            "version": 1,
            "bucket": self.storage.bucket,
            "sender": self.email,
            "recipient": peer,
            "bundle": self.peer_store.get_public_bundle(),
            "peer_info": peer_info.to_json(),
        }
        key = self.storage.pair(self.email, peer, "peering", "version")
        previous = self.storage.get_version(key)
        signed_info = self._signed(payload)
        if previous is None or signed_info != previous[0]:
            self.storage.put(
                key,
                signed_info,
                if_match=previous[1] if previous else None,
                if_absent=previous is None,
            )
