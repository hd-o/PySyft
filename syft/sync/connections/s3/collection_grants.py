"""Publish collection keys atomically with respect to grant withdrawal."""

import base64
import secrets
from collections.abc import Callable, Iterable
from typing import Literal
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, Field

from syft.sync.connections.s3.storage import S3Conflict, S3Storage, component
from syft.sync.peers.peer_store import PeerStore

NONCE_BYTES = 12
INDEX_WRITE_ATTEMPTS = 5


class _GrantIndex(BaseModel):
    version: Literal[1] = 1
    epoch: int = Field(default=0, ge=0)
    generation: str = Field(default_factory=lambda: uuid4().hex)
    revoked_request: str = ""
    revoked_before_epoch: int = Field(default=0, ge=0)
    # Each path maps to an owner-signed key release encrypted to this reader.
    manifests: dict[str, str] = Field(default_factory=dict)


class _ReaderGrant(BaseModel):
    version: Literal[1] = 1
    publication: str = Field(
        default_factory=lambda: uuid4().hex, pattern="^[a-f0-9]{32}$"
    )
    key: str = Field(
        default_factory=lambda: AESGCM.generate_key(bit_length=256).hex(),
        pattern="^[a-f0-9]{64}$",
    )
    epoch: int = Field(ge=0)
    files: list[str] = Field(default_factory=list)

    def directory(self, root: str, path: str) -> str:
        return f"{root}/files/{path}/{self.epoch}/{self.publication}/"


class S3CollectionGrants:
    """Only the conditional write to the reader's index releases a content key."""

    def __init__(
        self,
        storage: S3Storage,
        peers: PeerStore,
        current_approval: Callable[[str], str | None],
    ) -> None:
        self.storage = storage
        self.peers = peers
        self.current_approval = current_approval

    def _index(self, root: str) -> tuple[_GrantIndex, str | None]:
        current = self.storage.get_version(f"{root}/grants")
        if current is None:
            return _GrantIndex(), None
        return _GrantIndex.model_validate_json(current[0]), current[1]

    def _save(self, root: str, index: _GrantIndex, etag: str | None) -> str:
        return self.storage.put(
            f"{root}/grants",
            index.model_dump_json().encode(),
            if_match=etag,
            if_absent=etag is None,
        )

    def _start_publication(self, root: str) -> tuple[_GrantIndex, str]:
        index, etag = self._index(root)
        if etag is None:
            try:
                etag = self._save(root, index, None)
            except S3Conflict:
                index, etag = self._index(root)
                if etag is None:
                    raise
        return index, etag

    def _location(self, key: str) -> bytes:
        return f"{self.storage.bucket}/{key}\0".encode()

    def publish(
        self, reader: str, root: str, path: str, files: Iterable[tuple[str, bytes]]
    ) -> None:
        """Stage fresh ciphertext, then release its key under the observed generation."""
        # Even a first grant must observe an existing generation. Deleting or
        # revoking the index after this point invalidates the writer's ETag.
        index, etag = self._start_publication(root)
        approval = self.current_approval(reader)
        if not approval or approval == index.revoked_request:
            raise PermissionError(f"Collection reader {reader!r} is no longer approved")
        if path in index.manifests:
            return
        grant = _ReaderGrant(epoch=index.epoch)
        directory = grant.directory(root, path)
        try:
            cipher = AESGCM(bytes.fromhex(grant.key))
            for name, content in files:
                key = directory + component(name)
                nonce = secrets.token_bytes(NONCE_BYTES)
                self.storage.put_once(
                    key, nonce + cipher.encrypt(nonce, content, self._location(key))
                )
                grant.files.append(name)
            payload = (
                self._location(f"{root}/grants/{path}")
                + grant.model_dump_json().encode()
            )
            envelope = self.peers.encrypt(reader, payload)
            if self.current_approval(reader) != approval:
                raise PermissionError(
                    f"Collection reader {reader!r} was revoked during upload"
                )
        except Exception:
            # The publication's key has not left this process yet.
            self.storage.delete_prefix(directory)
            raise
        sealed = base64.b64encode(envelope).decode("ascii")
        try:
            if not self._commit(root, path, sealed, index, etag):
                self.storage.delete_prefix(directory)
        except S3Conflict:
            self.storage.delete_prefix(directory)
            raise

    def _commit(
        self, root: str, path: str, sealed: str, index: _GrantIndex, etag: str
    ) -> bool:
        """Return whether this publication supplied the collection's committed key."""
        generation = index.generation
        for _ in range(INDEX_WRITE_ATTEMPTS):
            index.manifests[path] = sealed
            try:
                self._save(root, index, etag)
                return True
            except S3Conflict:
                index, etag = self._index(root)
                if generation != index.generation or etag is None:
                    raise S3Conflict("The collection grant was invalidated")
                if index.manifests.get(path) == sealed:
                    return True  # A retry lost the response to our successful commit.
                if path in index.manifests:
                    return False
        raise S3Conflict("The collection grants index is busy")

    def paths(self, root: str) -> Iterable[str]:
        return self._index(root)[0].manifests.keys()

    def _grant(self, owner: str, root: str, path: str) -> _ReaderGrant:
        sealed = self._index(root)[0].manifests.get(path)
        if sealed is None:
            raise FileNotFoundError(f"No grant for collection {path}")
        envelope = base64.b64decode(sealed, validate=True)
        self.peers.verify_message(owner, envelope)
        payload = self.peers.decrypt(owner, envelope)
        location = self._location(f"{root}/grants/{path}")
        if not payload.startswith(location):
            raise ValueError("Collection grant does not match its location")
        return _ReaderGrant.model_validate_json(payload[len(location) :])

    def files(self, owner: str, root: str, path: str) -> tuple[str, list[str]]:
        grant = self._grant(owner, root, path)
        return grant.directory(root, path), grant.files

    def fetch(self, owner: str, root: str, path: str, name: str, handle: str) -> bytes:
        grant = self._grant(owner, root, path)
        if name not in grant.files or handle != grant.directory(root, path) + component(
            name
        ):
            raise PermissionError("File handle is outside the current collection grant")
        raw = self.storage.get(handle)
        try:
            return AESGCM(bytes.fromhex(grant.key)).decrypt(
                raw[:NONCE_BYTES], raw[NONCE_BYTES:], self._location(handle)
            )
        except InvalidTag as error:
            raise ValueError(
                "Collection ciphertext does not match its location"
            ) from error

    def invalidate(
        self, root: str, *, path: str | None = None, request: str | None = None
    ) -> int:
        """Invalidate in-flight key releases and return the first surviving epoch."""
        for _ in range(INDEX_WRITE_ATTEMPTS):
            current, etag = self._index(root)
            if etag is None and path is not None:
                return 0
            if request and current.revoked_request == request:
                return current.revoked_before_epoch
            retained = dict(current.manifests) if path is not None else {}
            retained.pop(path, None)
            cutoff = current.epoch + 1
            replacement = _GrantIndex(
                epoch=cutoff,
                manifests=retained,
                revoked_request=request or current.revoked_request,
                revoked_before_epoch=cutoff
                if request
                else current.revoked_before_epoch,
            )
            try:
                self._save(root, replacement, etag)
                return cutoff
            except S3Conflict:
                continue
        raise S3Conflict("Unable to withdraw the collection grants")

    def delete_revoked_files(self, root: str) -> None:
        """Retry physical cleanup after the revocation decision was persisted."""
        index, _ = self._index(root)
        self.delete_files_before(root, index.revoked_before_epoch)

    def delete_files_before(
        self, root: str, cutoff: int, path: str | None = None
    ) -> None:
        # A later approval can already be staging files. Only remove older epochs.
        files = f"{root}/files/"
        prefix = files if path is None else f"{files}{path}/"
        for key in self.storage.keys(prefix):
            parts = key.removeprefix(files).split("/")
            if len(parts) == 6 and parts[3].isdecimal() and int(parts[3]) < cutoff:
                self.storage.delete(key)
