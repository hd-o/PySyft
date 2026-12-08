"""The owner's private event log and encrypted recovery state in S3."""

from contextlib import AbstractContextManager
from threading import RLock
from urllib.parse import unquote

from syft.sync.checkpoints.checkpoint import IncrementalCheckpoint
from syft.sync.connections.naming import timestamp_from_message_name
from syft.sync.connections.protocols import OwnerStoreConnection
from syft.sync.connections.s3.storage import S3Conflict, S3MutableObjects, S3Storage
from syft.sync.peers.peer_store import PeerStore
from syft.sync.sync.delivery_tracker import (
    DELIVERY_STATE_VERSION,
    DeliveryState,
    DeliveryStateStore,
)


class S3DeliveryStateStore(DeliveryStateStore):
    """Only a confirmed S3 send establishes what a researcher can already retrieve."""

    def __init__(self, storage: S3Storage, peer_store: PeerStore) -> None:
        self._mutable = S3MutableObjects(storage)
        self._key = storage.member("owner", "delivery-views")
        self._peer_store = peer_store
        self._lock = RLock()

    def locked(self) -> AbstractContextManager:
        return self._lock

    def load(self) -> DeliveryState:
        with self._lock:
            data = self._mutable.read(self._key)
            if data is None:
                return DeliveryState(seeded=True)
            raw = self._peer_store.decrypt_and_verify_for_self_if_needed(data)
            state = DeliveryState.model_validate_json(raw)
            if state.version > DELIVERY_STATE_VERSION:
                raise ValueError(
                    f"Unsupported S3 delivery state version {state.version}"
                )
            return state

    def save(self, state: DeliveryState) -> None:
        with self._lock:
            state = state.model_copy(update={"seeded": True})
            data = self._peer_store.encrypt_for_self(state.model_dump_json().encode())
            self._mutable.write(self._key, data)

    def clear(self) -> None:
        with self._lock:
            self._mutable.read(self._key)
            self._mutable.delete(self._key)


class S3OwnerStoreConnection(OwnerStoreConnection):
    def __init__(self, storage: S3Storage) -> None:
        self.storage = storage
        self._mutable = S3MutableObjects(storage)
        self._checkpoint = storage.member("owner", "checkpoint")
        self._rolling = storage.member("owner", "rolling")
        self._events = storage.member("owner", "events") + "/"
        self._incrementals = storage.member("owner", "incrementals") + "/"
        self._read_incrementals: dict[str, str] = {}
        self._compacted_incrementals: dict[str, str] = {}

    def delivery_state_store(self, peer_store: PeerStore) -> DeliveryStateStore:
        return S3DeliveryStateStore(self.storage, peer_store)

    def append_event(self, name: str, data: bytes) -> str:
        key = self.storage.member("owner", "events", name)
        self.storage.put_once(key, data)
        return key

    def list_event_handles(self, since_timestamp: float | None = None) -> list[str]:
        events = []
        for key in self.storage.keys(self._events):
            name = unquote(key.removeprefix(self._events))
            timestamp = timestamp_from_message_name(name)
            if timestamp is not None and (
                since_timestamp is None or timestamp > since_timestamp
            ):
                events.append((timestamp, key))
        return [key for _, key in sorted(events)]

    def fetch(self, handle: str) -> bytes:
        if not handle.startswith(self._events):
            raise ValueError(
                "An event handle must name an object in this owner's event log"
            )
        return self.storage.get(handle)

    def put_checkpoint(self, name: str, data: bytes) -> str:
        key = self._mutable.write(self._checkpoint, data)
        # Only versions included by this writer are eligible for retirement.
        self._compacted_incrementals = self._read_incrementals
        self._read_incrementals = {}
        return key

    def latest_checkpoint(self) -> bytes | None:
        return self._mutable.read(self._checkpoint)

    def put_incremental(self, name: str, data: bytes) -> str:
        seq = IncrementalCheckpoint.filename_to_sequence_number(name)
        if seq is None or seq < 1:
            raise ValueError(f"Invalid incremental checkpoint name {name!r}")
        key = self.storage.member("owner", "incrementals", str(seq))
        try:
            self.storage.put(key, data, if_absent=True, metadata={"name": name})
        except S3Conflict:
            head = self.storage.head(key)
            if head is None or head["Metadata"].get("name") != name:
                raise
        return key

    def all_incrementals(self) -> list[bytes]:
        snapshot = {}
        contents = []
        for key in self.storage.keys(self._incrementals):
            value = self.storage.get_version(key)
            if value is None:
                raise S3Conflict("A checkpoint changed during restore; retry the read")
            data, snapshot[key] = value
            contents.append(data)
        self._read_incrementals = snapshot
        return contents

    def incremental_count(self) -> int:
        return sum(1 for _ in self.storage.keys(self._incrementals))

    def next_incremental_sequence(self) -> int:
        sequences = (
            int(key.removeprefix(self._incrementals))
            for key in self.storage.keys(self._incrementals)
        )
        return max(sequences, default=0) + 1

    def delete_incrementals(self) -> None:
        for key, version in self._compacted_incrementals.copy().items():
            self.storage.delete(key, if_match=version)
            del self._compacted_incrementals[key]

    def put_rolling_state(self, name: str, data: bytes) -> str:
        return self._mutable.write(self._rolling, data)

    def get_rolling_state(self) -> bytes | None:
        return self._mutable.read(self._rolling)

    def delete_rolling_state(self) -> None:
        self._mutable.delete(self._rolling)

    def delete_all(self) -> int:
        count = self.storage.delete_prefix(self.storage.member() + "/")
        for peer in self.storage.peers:
            prefix = self.storage.pair(self.storage.email, peer) + "/"
            count += self.storage.delete_prefix(prefix)
        return count
