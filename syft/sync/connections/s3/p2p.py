"""Immutable messages and receiver acknowledgments in directional S3 mailboxes."""

from collections.abc import Container, Iterator
from dataclasses import dataclass, field
import struct
from urllib.parse import unquote

from syft.sync.connections.naming import timestamp_from_message_name
from syft.sync.connections.protocols import P2PConnection
from syft.sync.connections.s3.storage import S3Storage
from syft.sync.connections.types import MessageKind, RawMessage, SendStatus


RECEIVE_BATCH_SIZE = 4
RECEIPT_BATCH_SIZE = 100


@dataclass
class MailboxCursor:
    """Advance past one page after the recipient processes its last pending message."""

    after: str | None = None
    next_after: str | None = None
    pending: set[str] = field(default_factory=set)

    def processed(self, msg_id: str) -> None:
        self.pending.discard(msg_id)
        if not self.pending:
            self.after = self.next_after


class S3P2PConnection(P2PConnection):
    """Each sender retains its encrypted message until the receiver acknowledges it."""

    def __init__(self, storage: S3Storage) -> None:
        self.storage = storage
        self._mailboxes: dict[tuple[str, MessageKind], MailboxCursor] = {}
        self._receipt_cursors: dict[str, str | None] = {}

    def _message_key(
        self, sender: str, recipient: str, kind: MessageKind, msg_id: str
    ) -> str:
        # S3's lexical listing order is numeric timestamp order for big-endian
        # nonnegative IEEE doubles. Both public message formats use Unix time.
        timestamp = timestamp_from_message_name(msg_id) or 0.0
        if timestamp < 0:
            raise ValueError("Message timestamps must be nonnegative")
        ordered_id = f"{struct.pack('>d', timestamp).hex()}_{msg_id}"
        return self.storage.pair(sender, recipient, "messages", kind.value, ordered_id)

    def send(
        self, peer: str, msg_id: str, data: bytes, kind: MessageKind
    ) -> SendStatus:
        if self.storage.nitro:
            self.storage.nitro.check_publication(peer)
        self.storage.put_once(
            self._message_key(self.storage.email, peer, kind, msg_id), data
        )
        return SendStatus.DELIVERED

    def message_context(
        self, sender: str, recipient: str, kind: MessageKind, msg_id: str
    ) -> bytes:
        """Bind an encrypted message to its collaboration, direction, kind and logical ID."""
        key = self._message_key(sender, recipient, kind, msg_id)
        return f"syft-s3-message-v1\x00{self.storage.bucket}\x00{key}\x00".encode()

    def delivered(self) -> list[str]:
        return []

    def _processed_key(self, peer: str, kind: MessageKind, msg_id: str) -> str:
        if kind == MessageKind.PROPOSED_CHANGES:
            return self.storage.member("owner", "processed", peer, kind.value, msg_id)
        return self.storage.member("watcher", peer, "processed", kind.value, msg_id)

    def _acknowledge(self, peer: str, kind: MessageKind, msg_id: str) -> None:
        key = self.storage.pair(
            self.storage.email, peer, "receipts", kind.value, msg_id
        )
        self.storage.put_once(key, b"")

    def _unprocessed_messages(
        self, peer: str, kind: MessageKind, keys: list[str]
    ) -> Iterator[RawMessage]:
        for key in keys:
            _, _, suffix = key.rpartition("/")
            _, _, encoded_id = suffix.partition("_")
            msg_id = unquote(encoded_id)
            if (
                not msg_id
                or self._message_key(peer, self.storage.email, kind, msg_id) != key
            ):
                continue
            if self.storage.exists(self._processed_key(peer, kind, msg_id)):
                # Also repair a stop between writing the record and its receipt.
                self._acknowledge(peer, kind, msg_id)
            else:
                data = self.storage.get(key)
                yield RawMessage(
                    sender=peer, msg_id=msg_id, kind=kind, data=data, handle=key
                )

    def receive(
        self,
        peer: str,
        kind: MessageKind,
        after: str | None = None,
        max_messages: int | None = None,
        already_received: Container[str] = frozenset(),
    ) -> list[RawMessage]:
        """Scan one ordered page per pass. Wrapping finds arrivals older than the cursor."""
        self.storage.require_peer(peer)
        self._collect_receipts(peer)
        limit = (
            RECEIVE_BATCH_SIZE
            if max_messages is None
            else min(max_messages, RECEIVE_BATCH_SIZE)
        )
        if limit <= 0:
            return []
        cursor = self._mailboxes.setdefault((peer, kind), MailboxCursor())
        prefix = (
            self.storage.pair(peer, self.storage.email, "messages", kind.value) + "/"
        )
        keys, next_after = self.storage.key_page(prefix, limit, cursor.after)
        messages = list(self._unprocessed_messages(peer, kind, keys))
        cursor.next_after = next_after
        cursor.pending = {message.msg_id for message in messages}
        if not messages:
            cursor.after = next_after
        return messages

    def mark_processed(self, message: RawMessage) -> None:
        kind, peer, msg_id = message.kind, message.sender, message.msg_id
        key = self._message_key(peer, self.storage.email, kind, msg_id)
        if message.handle != key:
            raise ValueError(
                "Processing a message requires its original mailbox handle"
            )
        self.storage.put_once(self._processed_key(peer, kind, msg_id), b"")
        self._acknowledge(peer, kind, msg_id)
        cursor = self._mailboxes.get((peer, kind))
        if cursor is not None:
            cursor.processed(msg_id)

    def _receipts(self, sender: str, recipient: str) -> Iterator[tuple[str, str]]:
        prefix = self.storage.pair(sender, recipient, "receipts") + "/"
        keys, next_after = self.storage.key_page(
            prefix, RECEIPT_BATCH_SIZE, self._receipt_cursors.get(prefix)
        )
        for receipt in keys:
            parts = receipt.removeprefix(prefix).split("/")
            if len(parts) != 2 or not parts[1]:
                continue
            try:
                kind = MessageKind(parts[0])
            except ValueError:
                continue
            msg_id = unquote(parts[1])
            yield receipt, self._message_key(recipient, sender, kind, msg_id)
        self._receipt_cursors[prefix] = next_after

    def _collect_receipts(self, peer: str) -> None:
        me = self.storage.email
        for _, message in self._receipts(peer, me):
            self.storage.delete(message)
        for receipt, message in self._receipts(me, peer):
            if not self.storage.exists(message):
                self.storage.delete(receipt)
