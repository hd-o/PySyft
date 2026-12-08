"""Exercise an interrupted grant and a later peer using the public RDS client."""

import json
import time
import sqlite3

import pytest

from tests.aws.test_s3_collaboration import (
    OWNER,
    SCIENTIST,
    enrolled_login,
    listed_objects,
    simulated_collaboration,
)
from tests.aws.test_nitro_job import (
    GUEST,
    OWNERS,
    POLICY,
    PROFILES,
    enrolled_clients,
    pair,
)
from syft.sync.connections.s3.config import S3ConnectionConfig
from syft.sync.connections.s3.nitro import NitroPeerKeys
from syft_enclaves import SyftEnclaveClient
from syft_rds.config import MOCK_DATASET_SPEC


def test_legacy_explicit_grants_require_owner_renewal(tmp_path):
    path = tmp_path / "enrollment.sqlite3"
    old = NitroPeerKeys(path, {GUEST: POLICY}, None, lambda peer: None)
    old.begin(GUEST)
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE nitro_regrants")
        db.execute("DROP TABLE nitro_grant_epochs")
        db.execute("PRAGMA user_version = 1")
    migrated = NitroPeerKeys(path, {GUEST: POLICY}, None, lambda peer: None)
    assert not migrated.may_restore_explicit_grant(GUEST, "old")
    migrated.record_collection_grant(GUEST, "renewed", migrated.grant_epoch(GUEST))
    assert migrated.may_restore_explicit_grant(GUEST, "renewed")
    assert not migrated.may_restore_explicit_grant(GUEST, "old")


def test_replacement_restores_only_current_mock_grants(tmp_path, monkeypatch):
    monkeypatch.setenv("PRE_SYNC", "false")
    monkeypatch.setattr(
        "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
        lambda email: tmp_path / f"SyftBox-{email}",
    )
    with simulated_collaboration(tmp_path, monkeypatch, PROFILES) as (
        bucket,
        region,
        roles,
        operator,
    ):
        guest, owner, _, _ = enrolled_clients(tmp_path, bucket, region, roles)
        catalog = owner._rds.sync_engine._connection_router.connections.collections_con
        peering = owner._rds.peer_manager.authenticated_peering
        workspace = owner._rds.syftbox_folder / owner.email
        mock, private = tmp_path / "mock.txt", tmp_path / "private.txt"
        mock.write_text("shared preview")
        private.write_text("owner-only payload")
        for tag, readers in [
            ("explicit", [GUEST]),
            ("wildcard", "any"),
            ("partial", [GUEST]),
            ("modified", [GUEST]),
            ("local", []),
        ]:
            owner.create_dataset(tag, mock, private, users=readers)
        # Even a signed remote "any" marker cannot widen today's local rules.
        local = owner._rds._mock_collections_for("local")[0]
        owner._rds.sync_engine.tag_collection_as_any(
            MOCK_DATASET_SPEC.wire_prefix(local.variant), "local", local.content_hash
        )
        owner.datasets.get("modified").mock_files[0].write_text("unpublished revision")
        dataset = owner.datasets.get("partial")
        # A specific file rule takes precedence over the directory-wide grant.
        perms = owner._rds.sync_engine.datasite_owner_syncer.perm_context
        perms.open((dataset.mock_files[0]).relative_to(workspace)).grant_read_access(
            OWNERS[1]
        )
        assert not perms.can_read(
            str(dataset.mock_files[0].relative_to(workspace)), GUEST
        )
        storage = S3ConnectionConfig(
            roster_path=tmp_path / "roster.json",
            bucket=bucket,
            region=region,
            profile=PROFILES[GUEST],
        )

        def replacement():
            new_guest = SyftEnclaveClient.for_enclave(
                GUEST, data_owners=list(OWNERS), storage=storage
            )
            bundle = new_guest._rds.peer_manager.peer_store.get_public_bundle()
            peering.accept_nitro_attestation(
                GUEST,
                peering.begin_nitro_attestation(GUEST),
                bundle,
                POLICY,
                time.time() + 300,
            )
            return new_guest

        guest = replacement()
        put = catalog._storage.put

        def interrupt_grant(key, data, **kwargs):
            if (
                key.endswith("/collections/grants")
                and len(json.loads(data)["manifests"]) > 1
            ):
                raise OSError("grant upload interrupted")
            return put(key, data, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(catalog._storage, "put", interrupt_grant)
            with pytest.raises(OSError, match="interrupted"):
                pair(owner, guest)
        assert peering.nitro.reset_stage(GUEST)
        assert (
            len(list(catalog._grants.paths(catalog._pair_root(owner.email, GUEST))))
            == 1
        )
        owner.load_peers()
        guest.load_peers()
        guest.sync()
        assert not peering.nitro.reset_stage(GUEST)
        assert {d.name for d in guest.datasets.get_all()} == {"explicit", "wildcard"}
        assert not list(guest._rds.syftbox_folder.rglob("private.txt"))

        owner._rds.revoke_peer(GUEST)
        guest = replacement()
        pair(owner, guest)
        guest.sync()
        assert {d.name for d in guest.datasets.get_all()} == {"wildcard"}
        owner._rds.share_dataset("explicit", [GUEST])
        guest = replacement()
        pair(owner, guest)
        guest.sync()
        assert {d.name for d in guest.datasets.get_all()} == {"explicit", "wildcard"}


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
