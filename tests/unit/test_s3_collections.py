"""S3 collection commits, file access and scoped cleanup."""

from pathlib import Path
import json

import pytest

from syft.sync.connections.s3.collections import S3CollectionsConnection
from syft.sync.connections.s3.storage import S3Conflict, S3Storage
from syft.sync.file_utils import compute_file_hashes
from syft.sync.peers.peer import Peer
from syft.sync.peers.peer_store import PeerStore
from syft.sync.sync.collection_spec import CollectionLayout, CollectionSyncSpec

BUCKET = "syft-collection-test"
OWNER = "owner@example.org"
READER = "reader@example.org"
LATER_READER = "later@example.org"
BASE_PREFIX = "mock"
WIRE_PREFIX = "mockv0"
FILES = {"mock.txt": b"mock sample", "dataset.yaml": b"title: test"}
TAG = "example set"
COLLECTION = (WIRE_PREFIX, TAG, compute_file_hashes(FILES))
SPECS = [
    CollectionSyncSpec.public(
        BASE_PREFIX,
        Path("public"),
        layouts=[CollectionLayout(variant="v0", local_subpath=Path("public/v0"))],
    ),
    CollectionSyncSpec.private("private", Path("private")),
]


@pytest.fixture
def collection_clients():
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        participants = (OWNER, READER, LATER_READER)
        connections = {}
        for email in participants:
            peers = PeerStore(email=email)
            peers.generate_keys()
            storage = S3Storage(client, BUCKET, email, participants)
            connections[email] = S3CollectionsConnection(
                storage,
                peers,
                SPECS,
                lambda handle, store=peers: "initial-approval"
                if handle in [peer.email for peer in store.approved_peers]
                else None,
            )
        _approve(connections[OWNER], connections[READER])
        yield connections


def _approve(owner, reader):
    for client, peer in ((owner, reader), (reader, owner)):
        client._peers.add_peer(Peer(email=peer._peers.email))
        client._peers.set_peer_bundle(
            peer._peers.email, peer._peers.get_public_bundle()
        )


def test_interrupted_grant_publishes_only_complete_collections(
    collection_clients, monkeypatch
):
    owner, reader = collection_clients[OWNER], collection_clients[READER]
    owner.create(*COLLECTION, OWNER)
    owner.upload(*COLLECTION, FILES)
    assert reader.list_shared_with_me(BASE_PREFIX) == []
    assert owner.download(*COLLECTION, OWNER) == FILES

    put = owner._storage.put_once

    def interrupt_grant(key, data):
        if key.startswith("pairs/") and key.endswith("mock.txt"):
            raise OSError("interrupted")
        put(key, data)

    with monkeypatch.context() as patch:
        patch.setattr(owner._storage, "put_once", interrupt_grant)
        with pytest.raises(OSError, match="interrupted"):
            owner.grant_read(*COLLECTION, [READER])
    assert reader.list_shared_with_me(BASE_PREFIX) == []
    owner.grant_read(*COLLECTION, [READER])
    owner.grant_read(*COLLECTION, [READER])
    assert reader.list_shared_with_me(BASE_PREFIX) == [
        dict(owner_email=OWNER, tag=TAG, content_hash=COLLECTION[2], variant="v0")
    ]
    assert reader.download(*COLLECTION, OWNER) == FILES
    handle = reader.list_files(*COLLECTION, OWNER)[0]["file_id"]
    assert b"title: test" not in reader._storage.get(handle)


def test_any_grant_survives_restore_and_revoke_is_scoped(collection_clients):
    owner, reader, later = [
        collection_clients[email] for email in (OWNER, READER, LATER_READER)
    ]
    handle = owner.create(*COLLECTION, OWNER)
    owner.upload(*COLLECTION, FILES)
    owner.mark_shared_with_any(*COLLECTION)
    owner.grant_read(*COLLECTION, [READER])
    restarted = S3CollectionsConnection(
        owner._storage, owner._peers, SPECS, owner._grants.current_approval
    )
    assert restarted.list_mine_with_permissions(BASE_PREFIX)[0].has_any_permission
    with pytest.raises(PermissionError, match="not approved"):
        restarted.grant_read(*COLLECTION, [LATER_READER])
    _approve(restarted, later)
    restarted.grant_read(*COLLECTION, [LATER_READER])
    restarted.revoke_peer(READER, "initial-approval")
    assert reader.list_shared_with_me(BASE_PREFIX) == []
    assert later.download(*COLLECTION, OWNER) == FILES
    assert restarted.download(*COLLECTION, OWNER) == FILES
    with pytest.raises(PermissionError):
        reader.delete_by_handle(handle)
    restarted.delete(BASE_PREFIX, TAG)
    assert list(restarted._storage.keys(restarted._owner_root + "/")) == []
    assert later.list_shared_with_me(BASE_PREFIX) == []


def test_private_backups_and_unscoped_handles_are_rejected(collection_clients):
    owner, reader = collection_clients[OWNER], collection_clients[READER]
    with pytest.raises(ValueError, match="private"):
        owner.create("private", TAG, COLLECTION[2], OWNER)
    with pytest.raises(ValueError, match="private"):
        owner.upload("private", TAG, COLLECTION[2], FILES)
    assert list(owner._storage.keys(owner._owner_root + "/")) == []
    bad_files = {"../escaped": b"outside"}
    with pytest.raises(ValueError, match="Invalid collection name"):
        owner.upload(WIRE_PREFIX, TAG, compute_file_hashes(bad_files), bad_files)
    owner.upload(*COLLECTION, FILES)
    owner.grant_read(*COLLECTION, [READER])
    with pytest.raises(PermissionError):
        reader.fetch_file(owner.list_files(*COLLECTION, OWNER)[0]["file_id"])

    first, second = (f["file_id"] for f in reader.list_files(*COLLECTION, OWNER))
    owner._storage.put(first, reader._storage.get(second))
    with pytest.raises(ValueError, match="location"):
        reader.fetch_file(first)


def test_revocation_between_approval_and_commit_blocks_key_release(
    collection_clients, monkeypatch
):
    owner, reader = collection_clients[OWNER], collection_clients[READER]
    owner.upload(*COLLECTION, FILES)
    pair = owner._storage.pair(OWNER, READER, "collections") + "/"
    put = owner._storage.client.put_object
    captured_files = []
    revoked = False

    def revoke_before_commit(**kwargs):
        nonlocal revoked
        key = kwargs["Key"]
        is_grant = key == pair + "grants" and json.loads(kwargs["Body"])["manifests"]
        if is_grant and not revoked:
            captured_files.extend(
                reader._storage.get(k) for k in reader._storage.keys(pair + "files/")
            )
            revoked = True
            owner.revoke_peer(READER, "initial-approval")
            owner.delete_revoked_files(READER)
        return put(**kwargs)

    monkeypatch.setattr(owner._storage.client, "put_object", revoke_before_commit)
    with pytest.raises(S3Conflict):
        owner.grant_read(*COLLECTION, [READER])
    assert revoked and len(captured_files) == len(FILES)
    assert not any(PeerStore.is_envelope(blob) for blob in captured_files)
    assert reader.list_shared_with_me(BASE_PREFIX) == []
    assert not json.loads(reader._storage.get(pair + "grants"))["manifests"]
    with pytest.raises(PermissionError, match="no longer approved"):
        owner.grant_read(*COLLECTION, [READER])
    monkeypatch.setattr(owner._grants, "current_approval", lambda _: "fresh-approval")
    owner.grant_read(*COLLECTION, [READER])
    assert reader.download(*COLLECTION, OWNER) == FILES
