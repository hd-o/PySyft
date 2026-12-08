"""The approval decision and both key-possession challenges survive a restart."""

import json

import pytest
from cryptography.exceptions import InvalidSignature

from syft.sync.connections.s3.config import AWSMember, S3Roster, prepare_s3_identity
from syft.sync.connections.s3.peering import S3PeeringConnection
from syft.sync.connections.s3.storage import S3Conflict, S3Storage
from syft.sync.encryption_policy import EncryptionPolicy
from syft.sync.peers.peer_store import PeerStore

DS = "researcher@example.org"
DO = "owner@example.org"
REGION = "us-east-1"
BUCKET = "syft-test-peering"
ACCOUNT = "123456789012"


def member(handle, role, fingerprint):
    return AWSMember(
        id=handle,
        provider="aws",
        role_arn=f"arn:aws:iam::{ACCOUNT}:role/team/{role}",
        role_id=f"AROA{role}",
        key_fingerprint=fingerprint,
    )


@pytest.fixture
def peers(tmp_path):
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        client = boto3.client("s3", region_name=REGION)
        client.create_bucket(Bucket=BUCKET)
        roster = S3Roster(
            version=1,
            members=[
                member(handle, role, prepare_s3_identity(handle, tmp_path / role))
                for handle, role in [(DS, "Researcher"), (DO, "Owner")]
            ],
        )
        roster_path = tmp_path / "roster.json"
        roster_path.write_text(roster.model_dump_json())
        ds, owner = [
            S3PeeringConnection(
                S3Storage(client, BUCKET, handle, tuple(roster.aws_members)),
                roster,
                PeerStore.create(handle, tmp_path / role, EncryptionPolicy.REQUIRED),
                roster_path,
            )
            for handle, role in [(DS, "Researcher"), (DO, "Owner")]
        ]
        yield ds, owner


def state(connection, peer):
    return connection.read_peer_registry()[peer]["state"]


def test_fresh_challenges_after_revocation(peers):
    ds, owner = peers
    ds.open_channels(DO)
    assert state(owner, DS) == "requested_by_peer"
    assert owner.read_peer_key_bundle(DS) is None
    owner.approve_request(DS)
    assert state(owner, DS) == "requested_by_peer"
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"

    key = ds.storage.pair(DS, DO, "peering", "decision")
    previous_confirmation = ds.storage.get(key)
    owner.revoke_peer(DS)
    assert state(ds, DO) == "rejected"
    assert ds.read_peer_key_bundle(DO) is None

    ds.open_channels(DO)
    owner.approve_request(DS)
    ds.storage.put(key, previous_confirmation)
    assert state(owner, DS) == "requested_by_peer"
    restarted = S3PeeringConnection(
        ds.storage, ds.roster, ds.peer_store, ds.roster_path
    )
    assert state(restarted, DO) == "accepted"
    assert state(owner, DS) == "accepted"


def test_rejection_withdraws_request_across_restart(peers):
    ds, owner = peers
    ds.open_channels(DO)
    assert state(owner, DS) == "requested_by_peer"
    owner.reject_request(DS)
    assert state(ds, DO) == "rejected"
    restarted = S3PeeringConnection(
        owner.storage, owner.roster, owner.peer_store, owner.roster_path
    )
    assert state(restarted, DS) == "rejected"
    ds.open_channels(DO)
    assert state(restarted, DS) == "requested_by_peer"


def test_changed_bundle_cannot_complete_challenge(peers):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    key = owner.storage.pair(DO, DS, "peering", "decision")
    approval = json.loads(owner.storage.get(key))
    approval["payload"]["bundle"]["extra"] = "replacement"
    owner.storage.put(key, json.dumps(approval).encode())
    with pytest.raises(InvalidSignature):
        ds.read_peer_key_bundle(DO)


def test_role_paths_and_stable_identity():
    enrolled = member(DO, "Owner", "a" * 64)
    caller = {
        "Account": ACCOUNT,
        "UserId": "AROAOwner:arbitrary-session.123",
        "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/Owner/arbitrary-session.123",
    }
    enrolled.verify_caller(caller)
    with pytest.raises(ValueError, match="credentials"):
        enrolled.verify_caller(
            caller | {"UserId": "AROARECREATED:arbitrary-session.123"}
        )
    with pytest.raises(ValueError, match="credentials"):
        enrolled.verify_caller(caller | {"Account": "987654321012"})


def test_explicit_binding_disambiguates_enrollment():
    enrolled = member(DS, "Researcher", "a" * 64)
    roster = S3Roster(version=1, members=[enrolled, {"id": DS, "provider": "gcp"}])
    with pytest.raises(ValueError, match="explicit provider"):
        roster.resolve(DS)
    assert (
        roster.resolve({"id": DS, "provider": "aws", "role_arn": enrolled.role_arn})
        == enrolled
    )
    with pytest.raises(ValueError, match="does not match"):
        roster.resolve(
            {"id": DS, "provider": "aws", "role_arn": enrolled.role_arn + "-other"}
        )


def test_changed_keys_require_new_enrollment_and_approval(peers, tmp_path):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"

    new_key = tmp_path / "replacement"
    new_pin = prepare_s3_identity(DS, new_key)
    replacement = PeerStore.create(DS, new_key, EncryptionPolicy.REQUIRED)
    with pytest.raises(ValueError, match="does not match enrollment"):
        S3PeeringConnection(ds.storage, ds.roster, replacement, ds.roster_path)

    roster = S3Roster(
        version=1,
        members=[
            ds.roster.aws_members[DS].model_copy(update={"key_fingerprint": new_pin}),
            owner.roster.aws_members[DO],
        ],
    )
    owner.roster_path.write_text(roster.model_dump_json())
    owner = S3PeeringConnection(
        owner.storage, roster, owner.peer_store, owner.roster_path
    )
    assert state(owner, DS) == "rejected"
    assert owner.verified_bundle(DS) is None

    # The old private state is encrypted to the retired key. Reset only the
    # researcher's state, then enroll and approve its new identity.
    ds.storage.delete_prefix(ds.storage.member() + "/")
    ds.storage.delete_prefix(ds.storage.pair(DS, DO) + "/")
    ds = S3PeeringConnection(ds.storage, roster, replacement, ds.roster_path)
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert owner.verified_bundle(DS) == replacement.get_public_bundle()


def test_local_enrollment_change_blocks_running_client(peers, tmp_path):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"
    path = tmp_path / "roster.json"
    path.write_text(ds.roster.model_dump_json())
    running = S3PeeringConnection(ds.storage, ds.roster, ds.peer_store, path)
    assert running.is_approved(DO)
    removed_owner = S3Roster(version=1, members=[ds.roster.aws_members[DS]])
    path.write_text(removed_owner.model_dump_json())
    with pytest.raises(ValueError, match="enrollment changed"):
        running.verified_bundle(DO)


def test_missing_peer_decision_withholds_encryption_key(peers):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"
    ds.storage.delete(ds.storage.pair(DS, DO, "peering", "decision"))
    assert owner.verified_bundle(DS) is None
    owner.revoke_peer(DS)
    assert state(owner, DS) == "rejected"


def test_interrupted_request_reuses_committed_challenge(peers, monkeypatch):
    ds, owner = peers
    decision = ds.storage.pair(DS, DO, "peering", "decision")
    put = ds.storage.put

    def lose_response(key, data, **conditions):
        version = put(key, data, **conditions)
        if key == decision:
            raise TimeoutError("Response lost after S3 committed the request")
        return version

    with monkeypatch.context() as patch:
        patch.setattr(ds.storage, "put", lose_response)
        with pytest.raises(TimeoutError):
            ds.open_channels(DO)
    original = ds.storage.get(decision)
    ds.open_channels(DO)
    assert ds.storage.get(decision) == original
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"


def test_bucket_rollback_cannot_restore_revoked_approval(peers):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"
    registry = owner.storage.member("owner", "registry", DS)
    mailbox = owner.storage.pair(DO, DS, "peering", "decision")
    old_registry = owner.storage.get(registry)
    old_decision = owner.storage.get(mailbox)
    owner.revoke_peer(DS)
    owner.storage.put(registry, old_registry)
    owner.storage.put(mailbox, old_decision)
    restarted = S3PeeringConnection(
        owner.storage, owner.roster, owner.peer_store, owner.roster_path
    )
    assert state(restarted, DS) == "rejected"
    assert restarted.verified_bundle(DS) is None


def test_new_machine_requires_new_peer_approval(peers, tmp_path):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"
    new_roster = tmp_path / "new-machine" / "roster.json"
    new_roster.parent.mkdir()
    new_roster.write_text(ds.roster.model_dump_json())
    recovered = S3PeeringConnection(ds.storage, ds.roster, ds.peer_store, new_roster)
    assert recovered.verified_bundle(DO) is None
    recovered.open_channels(DO)
    assert state(owner, DS) == "requested_by_peer"
    owner.approve_request(DS)
    assert state(recovered, DO) == "accepted"
    assert state(owner, DS) == "accepted"


def test_stale_local_enrollment_cannot_overwrite_revocation(peers, tmp_path):
    ds, owner = peers
    ds.open_channels(DO)
    owner.approve_request(DS)
    assert state(ds, DO) == "accepted"
    assert state(owner, DS) == "accepted"

    stale_roster = tmp_path / "old-device" / "roster.json"
    stale_roster.parent.mkdir()
    stale_roster.write_text(owner.roster.model_dump_json())
    stale = S3PeeringConnection(
        owner.storage, owner.roster, owner.peer_store, stale_roster
    )
    stale.decisions.path.write_bytes(owner.decisions.path.read_bytes())
    remote = owner.storage.member("owner", "registry", DS)
    old = owner.storage.get(remote)
    owner.revoke_peer(DS)
    revoked = owner.storage.get(remote)
    with pytest.raises(S3Conflict, match="another endpoint"):
        stale.verified_bundle(DS)
    assert owner.storage.get(remote) == revoked
    owner.storage.put(remote, old)
    with pytest.raises(S3Conflict, match="another endpoint"):
        stale.verified_bundle(DS)
    assert owner.verified_bundle(DS) is None
