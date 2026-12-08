"""Scoped S3 object operations shared by the five connection adapters."""

from collections.abc import Iterator
from typing import Any
from urllib.parse import quote
from uuid import uuid4

from syft.sync.connections.exceptions import ConnectionUnavailableError
from syft.sync.connections.s3.nitro import NitroPeerKeys

try:
    from botocore.exceptions import ConnectionError as SDKConnectionError
    from botocore.exceptions import HTTPClientError, IncompleteReadError
except ModuleNotFoundError:
    NETWORK_ERRORS = (OSError,)
else:
    NETWORK_ERRORS = (OSError, SDKConnectionError, HTTPClientError, IncompleteReadError)


class S3Conflict(Exception):
    """Another writer changed the object since this client read it."""


def component(value: str) -> str:
    """Encode a handle or identifier as exactly one S3 key component."""
    if not value or value in {".", ".."}:
        raise ValueError(f"Invalid S3 key component {value!r}")
    return quote(value, safe="@-._~")


def _error_code(error: Exception) -> str:
    return getattr(error, "response", {}).get("Error", {}).get("Code", "")


class S3Storage:
    def __init__(
        self, client: Any, bucket: str, email: str, peers: tuple[str, ...]
    ) -> None:
        self.client = client
        self.bucket = bucket
        self.email = email
        self.nitro: NitroPeerKeys | None = None
        self.peers = tuple(dict.fromkeys(peer for peer in peers if peer != email))
        self._writable = (self.member() + "/",) + tuple(
            self.pair(email, peer) + "/" for peer in self.peers
        )
        self._readable = self._writable + tuple(
            self.pair(peer, email) + "/" for peer in self.peers
        )

    def require_peer(self, peer: str) -> None:
        if peer not in self.peers:
            raise ValueError(f"{peer!r} is not enrolled in this S3 collaboration")

    def member(self, *parts: str) -> str:
        if self.nitro and self.nitro.own_boot and parts:
            parts = ("boots", self.nitro.own_boot, *parts)
        return "/".join(["members", component(self.email), *map(component, parts)])

    def pair(self, sender: str, recipient: str, *parts: str) -> str:
        if self.email == sender:
            self.require_peer(recipient)
        elif self.email == recipient:
            self.require_peer(sender)
        else:
            raise ValueError("Mailbox must include the authenticated participant")
        if self.nitro and parts:
            peer = recipient if sender == self.email else sender
            boot = self.nitro.boot(peer)
            if boot:
                parts = ("boots", boot, *parts)
        return "/".join(map(component, ("pairs", sender, recipient, *parts)))

    def _check_key(self, key: str, *, write: bool = False) -> None:
        prefixes = self._writable if write else self._readable
        if not key.startswith(prefixes):
            raise ValueError(f"S3 key outside this participant's scope: {key!r}")

    def _call(self, operation: str, **kwargs: Any) -> dict:
        try:
            return getattr(self.client, operation)(Bucket=self.bucket, **kwargs)
        except Exception as error:
            code = _error_code(error)
            if code in {
                "PreconditionFailed",
                "ConditionalRequestConflict",
                "412",
                "409",
            }:
                raise S3Conflict(kwargs.get("Key", "")) from error
            if code in {"NoSuchKey", "404", "NotFound"}:
                raise FileNotFoundError(kwargs.get("Key", "")) from error
            status = getattr(error, "response", {}).get("ResponseMetadata", {})
            unavailable = status.get("HTTPStatusCode", 0) >= 500
            if unavailable or isinstance(error, NETWORK_ERRORS):
                raise ConnectionUnavailableError(f"S3 {operation} failed") from error
            raise

    def _read_object(self, operation: str, key: str) -> dict | None:
        self._check_key(key)
        try:
            return self._call(operation, Key=key)
        except FileNotFoundError:
            return None
        except Exception as error:
            # With prefix-scoped ListBucket, GET of a missing key can return
            # 403. An authorized exact-prefix listing distinguishes absence.
            if _error_code(error) in {"AccessDenied", "403"} and not self.exists(key):
                return None
            raise

    def get_version(self, key: str) -> tuple[bytes, str] | None:
        obj = self._read_object("get_object", key)
        if obj is None:
            return None
        body = obj["Body"]
        try:
            return body.read(), obj["ETag"]
        except NETWORK_ERRORS as error:
            raise ConnectionUnavailableError(
                f"S3 download interrupted for {key}"
            ) from error
        finally:
            body.close()

    def exists(self, key: str) -> bool:
        self._check_key(key)
        page = self._call("list_objects_v2", Prefix=key, MaxKeys=1)
        return any(obj["Key"] == key for obj in page.get("Contents", ()))

    def directories(self, prefix: str) -> Iterator[str]:
        """List immediate subdirectories for cleanup, without loading their objects."""
        self._check_key(prefix)
        options = {}
        while True:
            page = self._call(
                "list_objects_v2", Prefix=prefix, Delimiter="/", **options
            )
            for directory in page.get("CommonPrefixes", ()):
                yield directory["Prefix"]
            if not page.get("IsTruncated"):
                break
            options = {"ContinuationToken": page["NextContinuationToken"]}

    def get_optional(self, key: str) -> bytes | None:
        current = self.get_version(key)
        return current[0] if current is not None else None

    def get(self, key: str) -> bytes:
        data = self.get_optional(key)
        if data is None:
            raise FileNotFoundError(key)
        return data

    def put(
        self,
        key: str,
        data: bytes,
        *,
        if_match: str | None = None,
        if_absent: bool = False,
        metadata: dict[str, str] | None = None,
    ) -> str:
        self._check_key(key, write=True)
        conditions = {}
        if if_match is not None:
            conditions["IfMatch"] = if_match
        if if_absent:
            conditions["IfNoneMatch"] = "*"
        if metadata is not None:
            conditions["Metadata"] = metadata
        return self._call("put_object", Key=key, Body=data, **conditions)["ETag"]

    def head(self, key: str) -> dict | None:
        """Get an object's version and metadata without downloading its contents."""
        return self._read_object("head_object", key)

    def put_once(self, key: str, data: bytes) -> None:
        """A retry with the same logical key may have different ciphertext."""
        try:
            self.put(key, data, if_absent=True)
        except S3Conflict:
            if not self.exists(key):
                raise

    def keys(self, prefix: str) -> Iterator[str]:
        self._check_key(prefix)
        if not prefix.endswith("/"):
            raise ValueError("S3 directory listings require a trailing slash")
        options = {}
        while True:
            page = self._call("list_objects_v2", Prefix=prefix, **options)
            for obj in page.get("Contents", ()):
                yield obj["Key"]
            if not page.get("IsTruncated"):
                break
            options["ContinuationToken"] = page["NextContinuationToken"]

    def key_page(
        self, prefix: str, limit: int, after: str | None
    ) -> tuple[list[str], str | None]:
        """List one bounded page. The next cursor is None when the scan can wrap."""
        self._check_key(prefix)
        if not prefix.endswith("/") or (
            after is not None and not after.startswith(prefix)
        ):
            raise ValueError("S3 cursor does not belong to the listing prefix")
        options = {"StartAfter": after} if after is not None else {}
        page = self._call("list_objects_v2", Prefix=prefix, MaxKeys=limit, **options)
        keys = [entry["Key"] for entry in page.get("Contents", ())]
        return keys, keys[-1] if page.get("IsTruncated") else None

    def delete(self, key: str, *, if_match: str | None = None) -> None:
        self._check_key(key, write=True)
        options = {"IfMatch": if_match} if if_match is not None else {}
        self._call("delete_object", Key=key, **options)

    def delete_prefix(self, prefix: str) -> int:
        self._check_key(prefix, write=True)
        count = 0
        for key in self.keys(prefix):
            self.delete(key)
            count += 1
        return count


class S3MutableObjects:
    """Compare each replacement or deletion with the version read by this client."""

    def __init__(self, storage: S3Storage) -> None:
        self.storage = storage
        self._versions: dict[str, str] = {}
        self._unconfirmed_writes: dict[str, str] = {}

    def read(self, key: str) -> bytes | None:
        value = self.storage.get_version(key)
        self._unconfirmed_writes.pop(key, None)
        if value is None:
            self._versions.pop(key, None)
            return None
        data, self._versions[key] = value
        return data

    def write(self, key: str, data: bytes) -> str:
        self._reconcile_write(key)
        version = self._versions.get(key)
        write_id = uuid4().hex
        try:
            self._versions[key] = self.storage.put(
                key,
                data,
                if_match=version,
                if_absent=version is None,
                metadata={"syft-write-id": write_id},
            )
        except (S3Conflict, ConnectionUnavailableError):
            self._unconfirmed_writes[key] = write_id
            raise
        return key

    def _reconcile_write(self, key: str) -> None:
        """Adopt a new ETag only when S3 confirms this client's interrupted PUT."""
        write_id = self._unconfirmed_writes.get(key)
        if write_id is None:
            return
        head = self.storage.head(key)
        if head is not None and head["Metadata"].get("syft-write-id") == write_id:
            self._versions[key] = head["ETag"]
        del self._unconfirmed_writes[key]

    def delete(self, key: str) -> None:
        self._reconcile_write(key)
        version = self._versions.get(key)
        if version is not None:
            self.storage.delete(key, if_match=version)
            self._versions.pop(key)
