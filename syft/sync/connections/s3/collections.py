"""Mock collections staged by their owner and published to individual readers."""

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Literal
from urllib.parse import unquote

from pydantic import BaseModel

from syft.sync.connections.base_connection import FileCollection
from syft.sync.connections.protocols import CollectionsConnection
from syft.sync.connections.s3.collection_grants import S3CollectionGrants
from syft.sync.connections.s3.storage import S3Storage, component
from syft.sync.file_utils import compute_file_hashes
from syft.sync.peers.peer_store import PeerStore
from syft.sync.sync.collection_spec import CollectionSyncSpec


def _local_name(name: str) -> str:
    """A single file or directory name that can be restored into a syftbox."""
    invalid_name = name in {"", ".", ".."} or "\x00" in name
    if invalid_name or PureWindowsPath(name).name != name:
        raise ValueError(f"Invalid collection name: {name!r}")
    return name


@dataclass(frozen=True)
class _Collection:
    prefix: str
    tag: str
    content_hash: str

    @property
    def path(self) -> str:
        return "/".join(
            component(part)
            for part in (self.prefix, _local_name(self.tag), self.content_hash)
        )

    @classmethod
    def from_path(cls, path: str) -> "_Collection":
        parts = path.split("/")
        if len(parts) != 3:
            raise ValueError("Invalid S3 collection handle")
        collection = cls(*(unquote(part) for part in parts))
        if collection.path != path:
            raise ValueError("Noncanonical S3 collection handle")
        return collection


class _CollectionManifest(BaseModel):
    version: Literal[1] = 1
    files: list[str]


class S3CollectionsConnection(CollectionsConnection):
    """Commit each collection by publishing its manifest after all its files."""

    def __init__(
        self,
        storage: S3Storage,
        peer_store: PeerStore,
        collection_specs: Iterable[CollectionSyncSpec],
        current_approval: Callable[[str], str | None],
    ) -> None:
        self._storage = storage
        self._peers = peer_store
        self._grants = S3CollectionGrants(storage, peer_store, current_approval)
        self._public_layouts = {
            spec.wire_prefix(layout.variant): (spec.prefix, layout.variant)
            for spec in collection_specs
            if not spec.owner_only
            for layout in spec.layouts
        }

    @property
    def _owner_root(self) -> str:
        return self._storage.member("owner", "collections")

    def _pair_root(self, sender: str, recipient: str) -> str:
        return self._storage.pair(sender, recipient, "collections")

    def _approved_peer_emails(self) -> list[str]:
        return [
            p.email
            for p in self._peers.approved_peers
            if p.email in self._storage.peers
        ]

    def _reader_root(self, owner_email: str) -> str:
        if owner_email == self._storage.email:
            return self._owner_root
        if owner_email not in self._approved_peer_emails():
            raise PermissionError(f"Unapproved collection owner {owner_email!r}")
        return self._pair_root(owner_email, self._storage.email)

    def validate_upload(self, prefix: str) -> None:
        """Allow only explicitly shareable collection layouts on S3."""
        if prefix not in self._public_layouts:
            raise ValueError(
                f"S3 cannot back up private or unconfigured collections ({prefix!r})"
            )

    def _put_encrypted(self, key: str, content: bytes) -> None:
        envelope = self._peers.encrypt_for_self(self._signed_location(key) + content)
        self._storage.put_once(key, envelope)

    def _signed_location(self, key: str) -> bytes:
        return f"{self._storage.bucket}/{key}\0".encode()

    def _get_decrypted(self, key: str) -> bytes:
        return self._decrypt(key, self._storage.get(key))

    def _decrypt(self, key: str, envelope: bytes) -> bytes:
        self._peers.verify_message_from_self(envelope)
        payload = self._peers.decrypt_for_self(envelope)
        context = self._signed_location(key)
        if not payload.startswith(context):
            raise ValueError("Collection contents do not match their S3 location")
        return payload[len(context) :]

    def create(self, prefix: str, tag: str, content_hash: str, owner_email: str) -> str:
        """Return the owner's scoped handle. Upload commits the collection."""
        if owner_email != self._storage.email:
            raise PermissionError("Only the owner can publish a collection")
        self.validate_upload(prefix)
        return f"{self._owner_root}/manifests/{_Collection(prefix, tag, content_hash).path}"

    def upload(
        self, prefix: str, tag: str, content_hash: str, files: dict[str, bytes]
    ) -> None:
        """Stage a complete, hash-checked copy for owner recovery and grants."""
        self.validate_upload(prefix)
        if compute_file_hashes(files) != content_hash:
            raise ValueError("Collection files do not match the content hash")
        path = _Collection(prefix, tag, content_hash).path
        manifest = _CollectionManifest(
            files=sorted(_local_name(name) for name in files)
        )
        for name in manifest.files:
            key = f"{self._owner_root}/files/{path}/{component(name)}"
            self._put_encrypted(key, files[name])
        self._put_encrypted(
            f"{self._owner_root}/manifests/{path}",
            manifest.model_dump_json().encode(),
        )

    def mark_shared_with_any(self, prefix: str, tag: str, content_hash: str) -> None:
        """Retain the owner's instruction to grant access to future approved peers."""
        self.validate_upload(prefix)
        path = _Collection(prefix, tag, content_hash).path
        self._put_encrypted(f"{self._owner_root}/any/{path}", b"any")

    def grant_read(
        self, prefix: str, tag: str, content_hash: str, users: list[str]
    ) -> None:
        """Copy a complete collection into each approved reader's mailbox."""
        self.validate_upload(prefix)
        if not users:
            return
        unapproved = set(users).difference(self._approved_peer_emails())
        if unapproved:
            raise PermissionError(
                f"Collection readers are not approved: {sorted(unapproved)}"
            )
        path = _Collection(prefix, tag, content_hash).path
        owner = self._storage.email
        handle = f"{self._owner_root}/manifests/{path}"
        manifest_bytes = self._get_decrypted(handle)
        manifest = _CollectionManifest.model_validate_json(manifest_bytes)
        for reader in dict.fromkeys(users):
            files = (
                (
                    name,
                    self._get_decrypted(
                        f"{self._owner_root}/files/{path}/{component(_local_name(name))}"
                    ),
                )
                for name in manifest.files
            )
            with self._peers.publishing_to(reader):
                nitro = self._storage.nitro
                tracked = nitro and reader in nitro.policies
                epoch = nitro.grant_epoch(reader) if tracked else 0
                self._grants.publish(
                    reader, self._pair_root(owner, reader), path, files
                )
                if tracked:
                    nitro.record_collection_grant(reader, handle, epoch)

    def _collections(self, root: str, prefix: str) -> Iterator[_Collection]:
        manifests = f"{root}/manifests/"
        for wire_prefix, (base_prefix, _) in self._public_layouts.items():
            if base_prefix == prefix:
                for key in self._storage.keys(f"{manifests}{component(wire_prefix)}/"):
                    yield _Collection.from_path(key.removeprefix(manifests))

    def list_mine_with_permissions(self, prefix: str) -> list[FileCollection]:
        """List committed owner copies and their authenticated future-peer grants."""
        result = []
        for collection in self._collections(self._owner_root, prefix):
            any_key = f"{self._owner_root}/any/{collection.path}"
            any_grant = self._storage.get_optional(any_key)
            has_any = any_grant is not None
            if has_any and self._decrypt(any_key, any_grant) != b"any":
                raise ValueError("Invalid S3 collection grant")
            result.append(
                FileCollection(
                    folder_id=f"{self._owner_root}/manifests/{collection.path}",
                    tag=collection.tag,
                    content_hash=collection.content_hash,
                    variant=self._public_layouts[collection.prefix][1],
                    has_any_permission=has_any,
                )
            )
        return result

    def list_shared_with_me(self, prefix: str) -> list[dict]:
        """List only committed grants in approved owners' incoming directions."""
        result = []
        for owner in self._approved_peer_emails():
            for path in self._grants.paths(self._reader_root(owner)):
                collection = _Collection.from_path(path)
                layout = self._public_layouts.get(collection.prefix)
                if layout is not None and layout[0] == prefix:
                    result.append(
                        dict(
                            owner_email=owner,
                            tag=collection.tag,
                            content_hash=collection.content_hash,
                            variant=layout[1],
                        )
                    )
        return result

    def list_files(
        self, prefix: str, tag: str, content_hash: str, owner_email: str
    ) -> list[dict]:
        """Return safe local names and scoped S3 handles from a signed manifest."""
        self.validate_upload(prefix)
        root = self._reader_root(owner_email)
        path = _Collection(prefix, tag, content_hash).path
        if owner_email == self._storage.email:
            data = self._get_decrypted(f"{root}/manifests/{path}")
            names = _CollectionManifest.model_validate_json(data).files
            directory = f"{root}/files/{path}/"
        else:
            directory, names = self._grants.files(owner_email, root, path)
        return [
            {
                "file_id": directory + component(_local_name(name)),
                "file_name": name,
            }
            for name in names
        ]

    def fetch_file(self, handle: str) -> bytes:
        """Read a file only from the owner's staging area or an approved incoming grant."""
        for owner in [self._storage.email, *self._approved_peer_emails()]:
            root = self._reader_root(owner)
            files_root = f"{root}/files/"
            if handle.startswith(files_root):
                parts = handle[len(files_root) :].split("/")
                expected_parts = 4 if owner == self._storage.email else 6
                name = _local_name(unquote(parts[-1]))
                if len(parts) != expected_parts or component(name) != parts[-1]:
                    raise ValueError("Invalid S3 collection file handle")
                path = "/".join(parts[:3])
                self.validate_upload(_Collection.from_path(path).prefix)
                if owner == self._storage.email:
                    return self._get_decrypted(handle)
                return self._grants.fetch(owner, root, path, name, handle)
        raise PermissionError(
            "S3 collection file handle is outside the readable prefixes"
        )

    def delete_by_handle(self, handle: str) -> None:
        """Remove just this owner copy and its outbound grants, including partial uploads."""
        manifests = f"{self._owner_root}/manifests/"
        if not handle.startswith(manifests):
            raise PermissionError("Collection handle is outside the owner's prefix")
        path = handle[len(manifests) :]
        self.validate_upload(_Collection.from_path(path).prefix)
        self._storage.delete(f"{self._owner_root}/any/{path}")
        for peer in self._storage.peers:
            for root in self._outgoing_collection_roots(peer):
                cutoff = self._grants.invalidate(root, path=path)
                if cutoff:
                    self._grants.delete_files_before(root, cutoff, path)
        self._storage.delete(handle)
        self._storage.delete_prefix(f"{self._owner_root}/files/{path}/")

    def _outgoing_collection_roots(self, peer: str) -> Iterator[str]:
        """Include grants from retired boots even after their attestation expired."""
        nitro = self._storage.nitro
        if nitro and (nitro.own_boot or peer in nitro.policies):
            pair = self._storage.pair(self._storage.email, peer)
            for directory in self._storage.directories(f"{pair}/boots/"):
                yield directory + "collections"
        else:
            yield self._pair_root(self._storage.email, peer)

    def delete(self, prefix: str, tag: str) -> None:
        """Remove all published layouts of the owner's named collection."""
        for collection in self.list_mine_with_permissions(prefix):
            if collection.tag == tag:
                self.delete_by_handle(collection.folder_id)

    def revoke_peer(self, peer: str, request: str) -> None:
        """Withdraw all keys for the retired peering request and invalidate older writers."""
        root = self._pair_root(self._storage.email, peer)
        self._grants.invalidate(root, request=request)

    def delete_revoked_files(self, peer: str) -> None:
        """Remove the revoked peer's ciphertext after its key grants were withdrawn."""
        self._grants.delete_revoked_files(self._pair_root(self._storage.email, peer))
