"""S3 mailbox, crash recovery, concurrency and prefix-scope contracts."""

import hashlib
import tracemalloc
from collections import Counter
from datetime import UTC, datetime, timedelta

import pytest

from syft.sync.connections.exceptions import ConnectionUnavailableError
from syft.sync.checkpoints.checkpoint import Checkpoint, IncrementalCheckpoint
from syft.sync.checkpoints.rolling_state import RollingState
from syft.sync.connections.s3.owner_store import S3OwnerStoreConnection
from syft.sync.connections.s3.p2p import RECEIVE_BATCH_SIZE, S3P2PConnection
from syft.sync.connections.s3.storage import S3Conflict, S3Storage
from syft.sync.connections.s3.watcher_store import S3WatcherStoreConnection
from syft.sync.connections.types import MessageKind, SendStatus
from syft.sync.messages.proposed_filechange import (
    ProposedFileChange,
    ProposedFileChangesMessage,
)
from syft.sync.events.file_change_event import FileChangeEventsMessage
from syft.sync.syftbox_manager import SyftboxManager
from syft.sync.sync.constants import CACHE_DIR
from syft.sync.sync.delivery_tracker import DELIVERY_VIEWS_FILENAME, DeliveryTracker
from tests.unit.utils import get_mock_event

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

BUCKET = "syft-test-storage"
OWNER = "owner@example.org"
RESEARCHER = "researcher+aws@example.org"
EVENT = MessageKind.FILE_EVENTS


@pytest.fixture
def stores():
    with moto.mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        yield (
            S3Storage(client, BUCKET, OWNER, (RESEARCHER,)),
            S3Storage(client, BUCKET, RESEARCHER, (OWNER,)),
        )


def test_retry_after_lost_response_preserves_first_message(stores, monkeypatch):
    owner, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    payload = b"encrypted message"
    calls = Counter()
    written = []
    put = owner.client.put_object

    def interrupt_response(**kwargs):
        calls["put"] += 1
        written.append(len(kwargs["Body"]))
        result = put(**kwargs)
        if calls["put"] == 1:
            raise ConnectionResetError("response lost after durable upload")
        return result

    def count_listing(**kwargs):
        calls["list"] += 1

    monkeypatch.setattr(owner.client, "put_object", interrupt_response)
    owner.client.meta.events.register("before-call.s3.ListObjectsV2", count_listing)
    with pytest.raises(ConnectionUnavailableError):
        sender.send(RESEARCHER, "msg", payload, EVENT)
    assert (
        sender.send(RESEARCHER, "msg", b"different ciphertext", EVENT)
        == SendStatus.DELIVERED
    )
    assert calls == {"put": 2, "list": 1}
    print(
        f"Lost-response retry: 1 conditional PUT and 1 LIST, {written[1]} request body bytes"
    )
    assert recipient.receive(OWNER, EVENT)[0].data == payload
    assert sender.delivered() == []


def test_receipt_survives_restart_and_late_replay(stores):
    owner, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    first = "syfteventsmessagev3_100.0_original.tar.gz"
    late = "syfteventsmessagev3_1.0_late.tar.gz"
    sender.send(RESEARCHER, first, b"first", EVENT)
    (message,) = recipient.receive(OWNER, EVENT)
    recipient.mark_processed(message)
    recipient = S3P2PConnection(researcher)
    assert recipient.receive(OWNER, EVENT) == []
    assert sender.receive(RESEARCHER, MessageKind.PROPOSED_CHANGES) == []
    assert not owner.exists(message.handle)
    assert recipient.receive(OWNER, EVENT) == []
    sender.send(RESEARCHER, first, b"duplicate encrypted differently", EVENT)
    sender.send(RESEARCHER, late, b"late", EVENT)
    assert [entry.data for entry in recipient.receive(OWNER, EVENT, after=first)] == [
        b"late"
    ]


def test_restart_recovers_interrupted_receipt(stores, monkeypatch):
    owner, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    sender.send(RESEARCHER, "msg", b"data", EVENT)
    (message,) = recipient.receive(OWNER, EVENT)

    def stop(*args):
        raise RuntimeError("stopped before receipt")

    monkeypatch.setattr(recipient, "_acknowledge", stop)
    with pytest.raises(RuntimeError):
        recipient.mark_processed(message)
    assert S3P2PConnection(researcher).receive(OWNER, EVENT) == []
    sender.receive(RESEARCHER, MessageKind.PROPOSED_CHANGES)
    assert not owner.exists(message.handle)


def test_failed_read_retries_without_skipping(stores, monkeypatch):
    owner, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    sender.send(RESEARCHER, "msgv2_1.0_first", b"one", EVENT)
    sender.send(RESEARCHER, "msgv2_2.0_second", b"two", EVENT)
    get = researcher.client.get_object

    def fail_first(**kwargs):
        if kwargs["Key"].endswith("first"):
            raise ConnectionResetError("read interrupted")
        return get(**kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(researcher.client, "get_object", fail_first)
        with pytest.raises(ConnectionUnavailableError):
            recipient.receive(OWNER, EVENT)
    assert [msg.data for msg in recipient.receive(OWNER, EVENT)] == [b"one", b"two"]


def test_checkpoint_cleanup_only_retires_published_inputs(stores):
    owner, _ = stores
    store = S3OwnerStoreConnection(owner)
    store.put_incremental("incremental_checkpoint_1_1.0.tar.gz", b"one")
    assert store.latest_checkpoint() is None
    assert store.all_incrementals() == [b"one"]
    restarted = S3OwnerStoreConnection(owner)
    assert restarted.all_incrementals() == [b"one"]
    store.put_checkpoint("checkpoint", b"full")
    assert restarted.latest_checkpoint() == b"full"
    assert restarted.all_incrementals() == [b"one"]
    restarted.put_incremental("incremental_checkpoint_2_2.0.tar.gz", b"two")
    store.delete_incrementals()
    assert S3OwnerStoreConnection(owner).all_incrementals() == [b"two"]


def test_competing_recovery_writes_preserve_winner(stores):
    owner, researcher = stores
    first, stale = S3OwnerStoreConnection(owner), S3OwnerStoreConnection(owner)
    assert first.latest_checkpoint() is stale.latest_checkpoint() is None
    first.put_checkpoint("checkpoint", b"winner")
    with pytest.raises(S3Conflict):
        stale.put_checkpoint("checkpoint", b"stale")
    assert stale.latest_checkpoint() == b"winner"
    first.put_incremental("incremental_checkpoint_1_1.0.tar.gz", b"winner")
    with pytest.raises(S3Conflict):
        stale.put_incremental("incremental_checkpoint_1_2.0.tar.gz", b"stale")
    watcher = S3WatcherStoreConnection(researcher)
    stale_watcher = S3WatcherStoreConnection(researcher)
    watcher.put_rolling_state(OWNER, b"first")
    assert stale_watcher.get_rolling_state(OWNER) == b"first"
    watcher.put_rolling_state(OWNER, b"second")
    with pytest.raises(S3Conflict):
        stale_watcher.put_rolling_state(OWNER, b"stale")
    assert stale_watcher.get_rolling_state(OWNER) == b"second"


def test_recovery_write_continues_after_lost_put_response(stores, monkeypatch):
    owner, _ = stores
    recovery = S3OwnerStoreConnection(owner)
    put = owner.client.put_object

    def lost_response(**kwargs):
        put(**kwargs)
        raise ConnectionResetError(
            "S3 committed the encrypted state before the disconnect"
        )

    with monkeypatch.context() as patch:
        patch.setattr(owner.client, "put_object", lost_response)
        with pytest.raises(ConnectionUnavailableError):
            recovery.put_rolling_state("rolling", b"first ciphertext")
    with monkeypatch.context() as patch:

        def lost_confirmation(**kwargs):
            raise ConnectionResetError("could not check the committed write")

        patch.setattr(owner.client, "head_object", lost_confirmation)
        with pytest.raises(ConnectionUnavailableError):
            recovery.put_rolling_state("rolling", b"next ciphertext")
    recovery.put_rolling_state("rolling", b"next ciphertext")
    recovery.put_rolling_state("rolling", b"third ciphertext")
    assert recovery.get_rolling_state() == b"third ciphertext"


def test_lost_response_cannot_adopt_competing_writers_version(stores, monkeypatch):
    owner, _ = stores
    first, second = S3OwnerStoreConnection(owner), S3OwnerStoreConnection(owner)
    put = owner.client.put_object

    def lost_response(**kwargs):
        put(**kwargs)
        raise ConnectionResetError("write reply lost")

    with monkeypatch.context() as patch:
        patch.setattr(owner.client, "put_object", lost_response)
        with pytest.raises(ConnectionUnavailableError):
            first.put_rolling_state("rolling", b"first")
    assert second.get_rolling_state() == b"first"
    second.put_rolling_state("rolling", b"second")
    with pytest.raises(S3Conflict):
        first.put_rolling_state("rolling", b"stale")
    assert second.get_rolling_state() == b"second"


def test_cleanup_preserves_recipient_state_and_outgoing_mail(stores):
    owner, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    sender.send(RESEARCHER, "for-researcher", b"one", EVENT)
    recipient.send(OWNER, "for-owner", b"two", MessageKind.PROPOSED_CHANGES)
    owner.put(owner.member("owner", "data"), b"owner state")
    state = researcher.member("watcher", OWNER, "state", "checkpoint")
    researcher.put(state, b"researcher state")
    with pytest.raises(ValueError):
        owner.delete(state)
    with pytest.raises(ValueError):
        S3OwnerStoreConnection(owner).fetch(state)
    assert S3OwnerStoreConnection(owner).delete_all() == 2
    assert researcher.get(state) == b"researcher state"
    assert sender.receive(RESEARCHER, MessageKind.PROPOSED_CHANGES)[0].data == b"two"


def test_paginated_transfer_bounds_batch_memory(stores, monkeypatch):
    owner, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    data = hashlib.shake_256(b"S3 transfer").digest(256 * 1024)
    message_count = RECEIVE_BATCH_SIZE * 3
    for i in range(message_count):
        sender.send(RESEARCHER, f"msgv2_{i}.0_id", data, EVENT)
    listing = researcher.client.list_objects_v2
    message_pages = []

    def count_pages(**kwargs):
        if kwargs["Prefix"].endswith("/messages/file_events/"):
            message_pages.append((kwargs.get("StartAfter"), kwargs["MaxKeys"]))
        return listing(**kwargs)

    monkeypatch.setattr(researcher.client, "list_objects_v2", count_pages)
    received = 0
    tracemalloc.start()
    try:
        while received < message_count:
            batch = recipient.receive(OWNER, EVENT)
            assert 0 < len(batch) <= RECEIVE_BATCH_SIZE
            assert all(message.data == data for message in batch)
            received += len(batch)
            recipient.mark_all_processed(batch)
            del batch
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(message_pages) == 3
    assert message_pages[0] == (None, RECEIVE_BATCH_SIZE)
    assert all(
        cursor and size == RECEIVE_BATCH_SIZE for cursor, size in message_pages[1:]
    )
    print(
        f"Received {received} x {len(data)} bytes, {RECEIVE_BATCH_SIZE} per batch: {peak} peak traced bytes (including moto)"
    )


def test_cursor_waits_for_processing_and_wraps_for_late_message(stores):
    _, researcher = stores
    sender, recipient = map(S3P2PConnection, stores)
    for timestamp in (2, 30, 1000):
        sender.send(RESEARCHER, f"msgv2_{timestamp}.0_id", b"data", EVENT)

    def next_page():
        return recipient.receive(OWNER, EVENT, max_messages=1)

    (first,) = next_page()
    assert "2.0" in first.msg_id
    assert next_page() == [first]
    recipient.mark_processed(first)
    sender.send(RESEARCHER, "msgv2_1.0_late", b"late", EVENT)
    (second,) = next_page()
    assert "30.0" in second.msg_id
    recipient.mark_processed(second)
    (last,) = next_page()
    assert "1000.0" in last.msg_id
    recipient.mark_processed(last)
    (late,) = next_page()
    assert late.data == b"late"


def test_session_renews_credentials_between_messages(stores):
    import botocore.session
    from botocore.credentials import RefreshableCredentials

    owner, researcher = stores
    now = datetime.now(UTC)
    clock = [now]
    refreshed = []

    def renew():
        refreshed.append(True)
        return {
            "access_key": "renewed-session",
            "secret_key": "fake",
            "token": "renewed",
            "expiry_time": (clock[0] + timedelta(hours=1)).isoformat(),
        }

    session = botocore.session.get_session()
    session._credentials = RefreshableCredentials(
        "original-session",
        "fake",
        "initial",
        now + timedelta(hours=1),
        renew,
        "assume-role",
        time_fetcher=lambda: clock[0],
    )
    client = session.create_client("s3", region_name="us-east-1")
    signing_keys = []

    def capture_signature(request, **kwargs):
        header = request.headers["Authorization"].decode()
        signing_keys.append(header.split("Credential=")[1].split("/")[0])

    client.meta.events.register("before-send.s3.PutObject", capture_signature)
    sender = S3P2PConnection(S3Storage(client, owner.bucket, OWNER, (RESEARCHER,)))
    sender.send(RESEARCHER, "first", b"one", EVENT)
    clock[0] += timedelta(hours=2)
    sender.send(RESEARCHER, "second", b"two", EVENT)
    assert signing_keys == ["original-session", "renewed-session"]
    assert refreshed == [True]


@pytest.fixture
def owner_and_researcher(stores):
    """Use the normal sync engine, with enrolled test peers and encrypted S3 IO."""
    researcher, owner = SyftboxManager.pair_with_mock_drive_service_connection(
        email1=OWNER, email2=RESEARCHER, use_in_memory_cache=False, encryption=True
    )
    for manager, storage in zip((owner, researcher), stores):
        router = manager._connection_router
        router.connections = router.connections.model_copy(
            update={
                "p2p_con": S3P2PConnection(storage),
                "owner_store_con": S3OwnerStoreConnection(storage),
                "watcher_store_con": S3WatcherStoreConnection(storage),
            }
        )
    store = owner._connection_router.connections.owner_store_con
    owner.datasite_owner_syncer.event_cache.delivery_tracker = DeliveryTracker(
        store.delivery_state_store(owner._connection_router.peer_store)
    )
    owner.sync(auto_checkpoint=False)
    return owner, researcher


def test_owner_waits_for_recoverable_state_before_receipt(
    owner_and_researcher, monkeypatch
):
    owner, researcher = owner_and_researcher
    owner.datasite_owner_syncer.perm_context.open("submitted/").grant_write_access(
        RESEARCHER
    )
    proposal = ProposedFileChangesMessage(
        sender_email=RESEARCHER,
        proposed_file_changes=[
            ProposedFileChange(
                path_in_datasite="submitted/job.txt",
                content="research code",
                datasite_email=OWNER,
            ),
        ],
    )
    researcher._connection_router.watcher_send_proposed_file_changes_message(
        OWNER, proposal
    )
    store = owner._connection_router.connections.owner_store_con
    p2p = owner._connection_router.connections.p2p_con
    with monkeypatch.context() as patch:

        def fail_save(*args):
            raise ConnectionUnavailableError("interrupted before durable save")

        patch.setattr(store, "put_rolling_state", fail_save)
        owner.sync(auto_checkpoint=False)
    assert len(p2p.receive(RESEARCHER, MessageKind.PROPOSED_CHANGES)) == 1
    owner.sync(auto_checkpoint=False)
    assert p2p.receive(RESEARCHER, MessageKind.PROPOSED_CHANGES) == []
    state = owner._connection_router.get_rolling_state()
    assert any(
        str(event.path_in_datasite) == "submitted/job.txt" for event in state.events
    )


def test_owner_resends_unsent_output_after_losing_views(
    owner_and_researcher, monkeypatch
):
    owner, researcher = owner_and_researcher
    syncer = owner.datasite_owner_syncer
    syncer.perm_context.open("shared/").grant_read_access(RESEARCHER)
    output = owner.syftbox_folder / OWNER / "shared" / "result.txt"
    output.parent.mkdir(exist_ok=True)
    output.write_text("job result")
    p2p = owner._connection_router.connections.p2p_con
    with monkeypatch.context() as patch:

        def fail_send(*args):
            raise ConnectionUnavailableError("interrupted after owner state was saved")

        patch.setattr(p2p, "send", fail_send)
        owner.sync(auto_checkpoint=False)
    (owner.syftbox_folder / CACHE_DIR / DELIVERY_VIEWS_FILENAME).unlink(missing_ok=True)
    owner.sync(auto_checkpoint=False)
    researcher.sync()
    assert (
        researcher.syftbox_folder / OWNER / "shared" / "result.txt"
    ).read_text() == "job result"


@pytest.mark.parametrize("state_kind", ["full", "incremental", "rolling"])
def test_owner_rejects_modified_recovery_ciphertext(
    owner_and_researcher, stores, state_kind
):
    owner, _ = owner_and_researcher
    storage, _ = stores
    router = owner._connection_router
    if state_kind == "full":
        key = router.upload_checkpoint(Checkpoint(email=OWNER))
        load = router.get_latest_checkpoint
    elif state_kind == "incremental":
        checkpoint = IncrementalCheckpoint(email=OWNER, sequence_number=1)
        key = router.upload_incremental_checkpoint(checkpoint)
        load = router.get_all_incremental_checkpoints
    else:
        key = router.upload_rolling_state(
            RollingState(email=OWNER, base_checkpoint_timestamp=0.0)
        )
        load = router.get_rolling_state
    original = storage.get(key)
    assert router.peer_store.is_envelope(original)
    assert load() is not None
    storage.put(key, original[:-1])
    with pytest.raises(ValueError):
        load()


@pytest.mark.parametrize("kind", ["checkpoint", "rolling"])
def test_watcher_rejects_state_from_another_owner(owner_and_researcher, stores, kind):
    _, researcher = owner_and_researcher
    _, storage = stores
    second_owner = "second-owner@example.org"
    store = S3Storage(storage.client, storage.bucket, RESEARCHER, (OWNER, second_owner))
    router = researcher._connection_router
    router.connections = router.connections.model_copy(
        update={"watcher_store_con": S3WatcherStoreConnection(store)}
    )
    cache = researcher.datasite_watcher_syncer.datasite_watcher_cache
    previous = Checkpoint(email=OWNER)
    cache._replace_local_checkpoint_state(OWNER, previous, None)
    if kind == "checkpoint":
        router.watcher_save_checkpoint(second_owner, Checkpoint(email=second_owner))
    else:
        router.watcher_save_rolling_state(
            second_owner,
            RollingState(email=second_owner, base_checkpoint_timestamp=0.0),
        )
    original = store.get(store.member("watcher", second_owner, "state", kind))
    store.put(store.member("watcher", OWNER, "state", kind), original)
    with pytest.raises(ValueError, match="location"):
        cache._restore_drive_checkpoint_state(OWNER)
    assert cache._load_local_checkpoint_state(OWNER) == (previous, None)


def test_unreachable_s3_restores_local_watcher_copy(owner_and_researcher, monkeypatch):
    from botocore.exceptions import EndpointConnectionError

    owner, researcher = owner_and_researcher
    event = get_mock_event(f"{OWNER}/received.txt")
    owner._connection_router.owner_write_event_messages_to_outbox(
        RESEARCHER, FileChangeEventsMessage(events=[event])
    )
    researcher.sync()
    received = researcher.syftbox_folder / event.path_in_syftbox
    received.unlink()
    cache = researcher.datasite_watcher_syncer.datasite_watcher_cache
    store = researcher._connection_router.connections.watcher_store_con

    def offline(**kwargs):
        raise EndpointConnectionError(endpoint_url="https://s3.invalid/")

    monkeypatch.setattr(store.storage.client, "list_objects_v2", offline)
    cache.init_peer_states([OWNER])
    assert received.read_text() == event.content


def test_owner_retries_interrupted_event_log_append(
    owner_and_researcher, stores, monkeypatch
):
    owner, _ = owner_and_researcher
    storage, _ = stores
    syncer = owner.datasite_owner_syncer
    event = get_mock_event(f"{OWNER}/result.txt")
    monkeypatch.setattr(
        "syft.sync.sync.datasite_owner_syncer.DEFAULT_ROLLING_STATE_UPLOAD_THRESHOLD", 2
    )
    syncer._queue_for_owner_state(FileChangeEventsMessage(events=[event]))
    with monkeypatch.context() as patch:

        def fail_upload(*args, **kwargs):
            raise ConnectionUnavailableError("interrupted event upload")

        patch.setattr(storage, "put_once", fail_upload)
        with pytest.raises(ConnectionUnavailableError):
            syncer.save_owner_state()
    syncer.save_owner_state()
    restored = syncer.get_all_accepted_events_messages()
    assert len(restored) == 1
    assert restored[0].events == [event]


def test_mailbox_rejects_ciphertext_under_another_message_id(
    owner_and_researcher, stores
):
    owner, researcher = owner_and_researcher
    storage, _ = stores
    sender = owner._connection_router
    receiver = researcher._connection_router
    original = FileChangeEventsMessage(events=[get_mock_event(f"{OWNER}/first.txt")])
    sender.owner_write_event_messages_to_outbox(RESEARCHER, original)
    (first,) = receiver.watcher_receive_events_messages(OWNER)
    raw, message = first
    assert message == original
    receiver.mark_all_processed([raw])
    p2p = sender.connections.p2p_con
    new_id = FileChangeEventsMessage(events=[]).message_filepath.as_string()
    p2p.send(RESEARCHER, new_id, storage.get(raw.handle), EVENT)
    with pytest.warns(UserWarning, match="mailbox"):
        (replay,) = receiver.watcher_receive_events_messages(OWNER)
    assert replay[0].msg_id == new_id
    assert replay[1] is None
