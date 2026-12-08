"""Private release on simulated S3, with the output of a verified Nitro challenge."""

import json
import time
from pathlib import Path
from uuid import uuid4

import pytest

from syft.sync.checkpoints.checkpoint import Checkpoint, IncrementalCheckpoint
from syft.sync.checkpoints.rolling_state import RollingState
from syft.sync.connections.exceptions import ConnectionUnavailableError
from syft.sync.connections.s3.config import S3ConnectionConfig, prepare_s3_identity
from syft.sync.connections.s3.nitro import boot_key_digest
from syft.sync.peers.exceptions import SyftPeerNotReadyError
from syft.sync.events.file_change_event import FileChangeEventsMessage
from syft_rds import login_do, login_ds
from tests.aws.test_s3_collaboration import (
    OWNER,
    PROFILES,
    SCIENTIST,
    enrolled_login,
    listed_objects,
    simulated_collaboration,
)

POLICY = "4" * 64


@pytest.mark.parametrize("source", ["log", "incremental", "rolling", "full"])
def test_s3_restore_preserves_owner_local_file_state(tmp_path, monkeypatch, source):
    with simulated_collaboration(tmp_path, monkeypatch) as (bucket, region, roles, _):
        login = enrolled_login(bucket, region, roles, tmp_path, monkeypatch)
        owner = login(OWNER)
        syncer = owner.sync_engine.datasite_owner_syncer
        folder = Path("private/syft_datasets/v0/input")
        retained, edited, deleted = (
            folder / name for name in ("retained", "edited", "deleted")
        )
        datasite = owner.syftbox_folder / OWNER
        (datasite / folder).mkdir(parents=True)
        (datasite / retained).write_bytes(b"retained")
        (datasite / edited).write_bytes(b"current")
        ordinary = Path("ordinary.txt")
        writes = syncer.event_cache.create_events_for_files(
            {edited: b"stale", deleted: b"deleted locally", ordinary: b"restore me"}
        )
        events = [
            *writes.events,
            syncer._deletion_event(str(retained)),
            syncer._deletion_event(str(deleted)),
        ]
        router = owner.sync_engine._connection_router
        if source == "full":
            router.upload_checkpoint(Checkpoint(email=OWNER).with_events(writes.events))
        elif source == "log":
            router.owner_write_events_message_to_syftbox(
                FileChangeEventsMessage(events=events)
            )
        elif source == "incremental":
            router.upload_incremental_checkpoint(
                IncrementalCheckpoint(email=OWNER, sequence_number=1, events=events)
            )
        else:
            router.upload_rolling_state(
                RollingState(email=OWNER, base_checkpoint_timestamp=0, events=events)
            )
        owner = login(OWNER)
        owner.sync()
        assert (datasite / retained).read_bytes() == b"retained"
        assert (datasite / edited).read_bytes() == b"current"
        assert not (datasite / deleted).exists()
        assert (datasite / ordinary).read_bytes() == b"restore me"


def test_owner_restart_preserves_shared_private_dataset(tmp_path, monkeypatch):
    with simulated_collaboration(tmp_path, monkeypatch) as (bucket, region, roles, _):
        login = enrolled_login(bucket, region, roles, tmp_path, monkeypatch)
        path = tmp_path / "roster.json"
        roster = json.loads(path.read_bytes())
        enclave = next(m for m in roster["members"] if m["id"] == SCIENTIST)
        del enclave["key_fingerprint"]
        enclave["nitro_policy_sha256"] = POLICY
        path.write_text(json.dumps(roster))
        owner = login(OWNER)
        private, mock = tmp_path / "private.txt", tmp_path / "mock.txt"
        private.write_text("retained owner data")
        mock.write_text("preview")
        owner.create_dataset("input", mock, private)
        with pytest.raises(SyftPeerNotReadyError):
            owner.share_private_dataset("input", SCIENTIST)
        owner.sync()
        owner = login(OWNER)
        owner.sync()
        private_dir = owner.datasets.get("input").private_dir
        assert (private_dir / "private.txt").read_bytes() == private.read_bytes()
        with pytest.raises(SyftPeerNotReadyError):
            owner.share_private_dataset("input", SCIENTIST)


def test_private_share_retries_after_verified_guest_restart(tmp_path, monkeypatch):
    with simulated_collaboration(tmp_path, monkeypatch) as (
        bucket,
        region,
        roles,
        operator,
    ):
        s3 = operator.client("s3")
        roster = tmp_path / "roster.json"
        owner_keys = tmp_path / "owner-keys"
        roster.write_text(
            json.dumps(
                {
                    "version": 1,
                    "members": [
                        {
                            "id": OWNER,
                            "provider": "aws",
                            **roles[OWNER],
                            "key_fingerprint": prepare_s3_identity(OWNER, owner_keys),
                        },
                        {
                            "id": SCIENTIST,
                            "provider": "aws",
                            **roles[SCIENTIST],
                            "nitro_policy_sha256": POLICY,
                        },
                    ],
                }
            )
        )
        workspaces = {OWNER: tmp_path / "owner", SCIENTIST: tmp_path / "first-boot"}
        monkeypatch.setattr(
            "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
            workspaces.__getitem__,
        )

        def login(handle):
            config = S3ConnectionConfig(
                bucket=bucket,
                region=region,
                roster_path=roster,
                profile=PROFILES[handle],
            )
            if handle == OWNER:
                return login_do(handle, key_file=owner_keys, storage=config, sync=False)
            return login_ds(handle, storage=config, sync=False)

        def verify_and_peer(owner, guest):
            peering = owner.peer_manager.authenticated_peering
            nonce = peering.begin_nitro_attestation(guest.email)
            bundle = guest.peer_manager.peer_store.get_public_bundle()
            peering.accept_nitro_attestation(
                guest.email, nonce, bundle, POLICY, time.time() + 120
            )
            guest.add_peer(owner.email)
            owner.load_peers()
            owner.approve_peer_request(guest.email)
            guest.load_peers()
            owner.load_peers()
            return nonce, bundle

        owner, guest = login(OWNER), login(SCIENTIST)
        marker = f"private-{uuid4()}"
        private, mock = tmp_path / "private.txt", tmp_path / "mock.txt"
        private.write_text(marker)
        mock.write_text("public preview")
        owner.create_dataset("trial", mock, private, users=[])
        owner.create_dataset("withdrawn", mock, private, users=[])
        peering = owner.peer_manager.authenticated_peering
        with pytest.raises(SyftPeerNotReadyError):
            owner.share_private_dataset("withdrawn", guest.email)
        owner.delete_dataset("withdrawn", require_confirmation=False)
        assert list(peering.nitro.pending_shares(guest.email)) == []
        with pytest.raises(SyftPeerNotReadyError):
            owner.share_private_dataset("trial", guest.email)
        assert not any("/messages/" in key for key in listed_objects(s3, bucket))
        owner = login(OWNER)
        nonce, bundle = verify_and_peer(owner, guest)
        peering = owner.peer_manager.authenticated_peering
        first_boot = boot_key_digest(bundle)

        # Install a new challenge while an encrypted PUT is waiting for the SDK.
        # Register at the head of the actual HTTP event so the transport guard runs after it.
        def expire_prepared_request(request, **kwargs):
            if "/messages/" in request.url:
                peering.begin_nitro_attestation(guest.email)

        event = peering.storage.client.meta.events
        event.register_first("before-send.s3.PutObject", expire_prepared_request)
        with pytest.raises(SyftPeerNotReadyError):
            owner.sync_engine.datasite_owner_syncer.send_pending_private_shares(
                guest.email, peering
            )
        event.unregister("before-send.s3.PutObject", expire_prepared_request)
        assert not any("/messages/" in key for key in listed_objects(s3, bucket))
        with pytest.raises(ValueError, match="already consumed"):
            peering.accept_nitro_attestation(
                guest.email, nonce, bundle, POLICY, time.time() + 120
            )
        challenge = peering.begin_nitro_attestation(guest.email)
        for wrong_bundle, policy, expiry in [
            (bundle, "5" * 64, time.time() + 120),
            (bundle, POLICY, time.time() - 1),
            (
                owner.peer_manager.peer_store.get_public_bundle(),
                POLICY,
                time.time() + 120,
            ),
        ]:
            with pytest.raises(ValueError):
                peering.accept_nitro_attestation(
                    guest.email, challenge, wrong_bundle, policy, expiry
                )
            with pytest.raises(SyftPeerNotReadyError):
                owner.sync_engine.datasite_owner_syncer.send_pending_private_shares(
                    guest.email, peering
                )
        assert not any("/messages/" in key for key in listed_objects(s3, bucket))
        peering.accept_nitro_attestation(
            guest.email, challenge, bundle, POLICY, time.time() + 120
        )
        put_once = peering.storage.put_once

        def lose_upload_response(key, data):
            put_once(key, data)
            if "/messages/" in key:
                raise ConnectionUnavailableError("response lost after storage")

        with monkeypatch.context() as patch:
            patch.setattr(peering.storage, "put_once", lose_upload_response)
            with pytest.raises(ConnectionUnavailableError):
                owner.sync_engine.datasite_owner_syncer.send_pending_private_shares(
                    guest.email, peering
                )
        (old_message,) = [
            key for key in listed_objects(s3, bucket) if "/messages/" in key
        ]
        guest.syftbox_folder.rename(tmp_path / "retired-guest")
        owner, guest = login(OWNER), login(SCIENTIST)
        _, new_bundle = verify_and_peer(owner, guest)
        assert boot_key_digest(new_bundle) != first_boot
        owner.sync()
        assert old_message.replace(
            first_boot, boot_key_digest(new_bundle)
        ) in listed_objects(s3, bucket)
        guest.sync()
        delivered = [
            p for p in guest.syftbox_folder.rglob("private.txt") if p.is_file()
        ]
        assert any(p.read_text() == marker for p in delivered)
        for key in listed_objects(s3, bucket):
            assert (
                marker.encode()
                not in s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            )

        # The owner can revoke a guest with expired evidence and finish S3
        # cleanup later, even if another client attests the same boot again.
        peering = owner.peer_manager.authenticated_peering
        peering.begin_nitro_attestation(guest.email)
        with monkeypatch.context() as patch:

            def unavailable(key):
                raise ConnectionUnavailableError("S3 offline")

            patch.setattr(peering.storage, "get_version", unavailable)
            with pytest.raises(ConnectionUnavailableError):
                owner.revoke_peer(guest.email)
        nonce = peering.begin_nitro_attestation(guest.email)
        peering.accept_nitro_attestation(
            guest.email, nonce, new_bundle, POLICY, time.time() + 120
        )
        assert peering.verified_bundle(guest.email) is None


def test_researcher_reprovisions_exact_pending_job(tmp_path, monkeypatch):
    with simulated_collaboration(tmp_path, monkeypatch) as (bucket, region, roles, _):
        login = enrolled_login(bucket, region, roles, tmp_path, monkeypatch)
        path = tmp_path / "roster.json"
        roster = json.loads(path.read_bytes())
        enclave = next(m for m in roster["members"] if m["id"] == OWNER)
        del enclave["key_fingerprint"]
        enclave["nitro_policy_sha256"] = POLICY
        path.write_text(json.dumps(roster))
        researcher, guest = login(SCIENTIST), login(OWNER)

        def peer_with_boot(guest):
            peering = researcher.peer_manager.authenticated_peering
            nonce = peering.begin_nitro_attestation(OWNER)
            bundle = guest.peer_manager.peer_store.get_public_bundle()
            peering.accept_nitro_attestation(
                OWNER, nonce, bundle, POLICY, time.time() + 120
            )
            researcher.add_peer(OWNER)
            guest.load_peers()
            guest.approve_peer_request(SCIENTIST)
            researcher.load_peers()
            guest.load_peers()

        peer_with_boot(guest)
        code = tmp_path / "analysis.py"
        code.write_text("print(17)")
        peering = researcher.peer_manager.authenticated_peering
        challenge = peering.begin_nitro_attestation(OWNER)
        with pytest.raises(SyftPeerNotReadyError):
            researcher.submit_python_job(
                user=OWNER, code_path=str(code), job_name="trial", force_submission=True
            )
        assert (
            researcher.sync_engine.datasite_watcher_syncer.send_queue.recipients()
            == [OWNER]
        )
        bundle = guest.peer_manager.peer_store.get_public_bundle()
        peering.accept_nitro_attestation(
            OWNER, challenge, bundle, POLICY, time.time() + 120
        )
        researcher.sync()
        guest.sync()
        assert guest.jobs[0].status == "pending"
        guest.sync()
        researcher.sync()
        job = researcher.jobs[0]
        assert job.status == "pending"
        with pytest.raises(ValueError, match="already submitted"):
            researcher.reprovision_pending_job(job)
        guest.syftbox_folder.rename(tmp_path / "first-boot")
        keys = tmp_path / f"{OWNER}.json"
        keys.rename(tmp_path / "retired-keys")
        prepare_s3_identity(OWNER, keys)
        guest = login(OWNER)
        peer_with_boot(guest)
        assert len(guest.jobs) == 0
        source = next(job.code_dir.glob("*.py"))
        source.write_text("print(42)")
        with pytest.raises(ValueError, match="differs"):
            researcher.reprovision_pending_job(job)
        source.write_text("print(17)")
        researcher.reprovision_pending_job(job)
        guest.sync()
        assert len(guest.jobs) == 1
        assert guest.jobs[0].code == "print(17)"
        assert guest.jobs[0].status == "pending"
