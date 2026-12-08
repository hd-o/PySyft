"""The default owner cleanup withdraws the files the scientist actually received."""

from tests.aws.test_s3_collaboration import (
    OWNER,
    SCIENTIST,
    enrolled_login,
    simulated_collaboration,
)


def test_owner_cleanup_removes_only_mirrored_files(tmp_path, monkeypatch):
    with simulated_collaboration(tmp_path, monkeypatch) as (bucket, region, roles, _):
        login = enrolled_login(bucket, region, roles, tmp_path, monkeypatch)
        owner, scientist = login(OWNER), login(SCIENTIST)
        scientist.add_peer(OWNER)
        owner.approve_peer_request(SCIENTIST)
        scientist.load_peers()
        owner.load_peers()
        owner.sync_engine.datasite_owner_syncer.perm_context.open(
            "shared/"
        ).grant_read_access(SCIENTIST)
        source = owner.syftbox_folder / OWNER / "shared" / "report.txt"
        source.parent.mkdir(exist_ok=True)
        source.write_text("authorized synthetic report")
        owner.sync()
        scientist.sync()
        mirrored = scientist.syftbox_folder / OWNER / "shared" / "report.txt"
        assert mirrored.exists()
        unrelated = mirrored.with_name("my-local-notes")
        unrelated.write_text("keep")
        owner.delete_syftbox()
        scientist.sync()
        assert not mirrored.exists()
        assert unrelated.read_text() == "keep"
        assert not scientist.peer_manager.approved_peers
