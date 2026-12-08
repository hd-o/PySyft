"""Exercise an interrupted grant and a later peer using the public RDS client."""

import json

import pytest

from tests.aws.test_s3_collaboration import (
    OWNER,
    SCIENTIST,
    enrolled_login,
    listed_objects,
    simulated_collaboration,
)


@pytest.fixture
def rds_collaboration(tmp_path, monkeypatch):
    with simulated_collaboration(tmp_path, monkeypatch) as (
        bucket,
        region,
        roles,
        operator,
    ):
        login = enrolled_login(bucket, region, roles, tmp_path, monkeypatch)
        yield login(OWNER), login(SCIENTIST), operator.client("s3"), bucket


def test_private_backup_and_interrupted_grant_leave_no_objects(
    rds_collaboration, tmp_path, monkeypatch
):
    owner, scientist, s3, bucket = rds_collaboration
    mock = tmp_path / "mock.txt"
    private = tmp_path / "private.txt"
    mock.write_text("preview")
    private.write_text("private input")
    before = listed_objects(s3, bucket)
    with pytest.raises(ValueError, match="private"):
        owner.create_dataset("example", mock, private, upload_private=True)
    assert listed_objects(s3, bucket) == before
    assert not owner.datasets.get_all()

    scientist.add_peer(owner.email)
    owner.load_peers()
    owner.approve_peer_request(scientist.email)
    scientist.load_peers()
    owner.load_peers()
    collections = owner.sync_engine._connection_router.connections.collections_con
    put = collections._storage.put

    def interrupt_manifest(key, data, **conditions):
        if key.endswith("/collections/grants") and json.loads(data)["manifests"]:
            raise OSError("grant interrupted")
        return put(key, data, **conditions)

    with monkeypatch.context() as patch:
        patch.setattr(collections._storage, "put", interrupt_manifest)
        with pytest.raises(OSError, match="grant interrupted"):
            owner.create_dataset("example", mock, private, users=[scientist.email])
    for key in listed_objects(s3, bucket):
        if "/collections/" in key:
            assert key.endswith("/grants")
            assert not json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())[
                "manifests"
            ]
    assert not owner.datasets.get_all()
    owner.create_dataset("example", mock, private, users=[scientist.email])
    scientist.sync()
    assert (
        scientist.datasets.get("example", datasite=owner.email)
        .mock_files[0]
        .read_text()
        == "preview"
    )


def test_any_dataset_granted_on_approval_and_withdrawn_on_revocation(
    rds_collaboration, tmp_path, monkeypatch
):
    owner, scientist, s3, bucket = rds_collaboration
    mock = tmp_path / "mock.txt"
    private = tmp_path / "private.txt"
    mock.write_text("new peer preview")
    private.write_text("private input")
    owner.create_dataset("example", mock, private, users="any")
    owner.create_dataset("reused", mock, private, users="any")
    owner.delete_dataset("reused", require_confirmation=False)
    owner.create_dataset("reused", mock, private, users=[])
    grants = f"pairs/{owner.email}/{scientist.email}/collections/"
    assert not listed_objects(s3, bucket, grants + "files/")

    scientist.add_peer(owner.email)
    owner.load_peers()
    owner.approve_peer_request(scientist.email)
    scientist.load_peers()
    owner.load_peers()
    scientist.sync()
    assert not any("/reused/" in key for key in listed_objects(s3, bucket, grants))
    assert (
        scientist.datasets.get("example", datasite=owner.email)
        .mock_files[0]
        .read_text()
        == "new peer preview"
    )

    # A notebook can stop after the grant index is invalidated but before the
    # peer decision is persisted. The old approval still cannot release keys.
    peering = owner.sync_engine._connection_router.connections.peering_con
    save = peering._save

    def interrupt_revoke(session, etag):
        if session.state.value == "rejected":
            raise OSError("interrupted revoke")
        return save(session, etag)

    with monkeypatch.context() as patch:
        patch.setattr(peering, "_save", interrupt_revoke)
        with pytest.raises(OSError, match="interrupted revoke"):
            owner.revoke_peer(scientist.email)
    with pytest.raises(PermissionError, match="no longer approved"):
        owner.share_dataset("example", [scientist.email], sync=False)
    owner.revoke_peer(scientist.email)
    assert not listed_objects(s3, bucket, grants + "files/")
    assert not json.loads(
        s3.get_object(Bucket=bucket, Key=grants + "grants")["Body"].read()
    )["manifests"]
    assert (
        owner.datasets.get("example", datasite=owner.email).private_files[0].read_text()
        == "private input"
    )
