"""The researcher's encrypted snapshots of each owner's files."""

from syft.sync.connections.protocols import WatcherStoreConnection
from syft.sync.connections.s3.storage import S3MutableObjects, S3Storage


class S3WatcherStoreConnection(WatcherStoreConnection):
    def __init__(self, storage: S3Storage) -> None:
        self.storage = storage
        self._mutable = S3MutableObjects(storage)

    def _key(self, peer: str, *parts: str) -> str:
        self.storage.require_peer(peer)
        return self.storage.member("watcher", peer, *parts)

    def state_context(self, peer: str, kind: str) -> bytes:
        key = self._key(peer, "state", kind)
        return f"syft-s3-watcher-v1/{self.storage.bucket}/{key}\0".encode()

    def put_checkpoint(self, peer: str, data: bytes) -> None:
        self._mutable.write(self._key(peer, "state", "checkpoint"), data)

    def get_checkpoint(self, peer: str) -> bytes | None:
        return self._mutable.read(self._key(peer, "state", "checkpoint"))

    def put_rolling_state(self, peer: str, data: bytes) -> None:
        self._mutable.write(self._key(peer, "state", "rolling"), data)

    def get_rolling_state(self, peer: str) -> bytes | None:
        return self._mutable.read(self._key(peer, "state", "rolling"))

    def reset(self, peer: str) -> None:
        self.storage.delete_prefix(self._key(peer) + "/")
        self._mutable.read(self._key(peer, "state", "checkpoint"))
        self._mutable.read(self._key(peer, "state", "rolling"))

    def peers_with_saved_state(self) -> list[str]:
        saved = []
        for peer in self.storage.peers:
            if next(self.storage.keys(self._key(peer, "state") + "/"), None):
                saved.append(peer)
        return saved
