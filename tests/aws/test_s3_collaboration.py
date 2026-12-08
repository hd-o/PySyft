"""Run the ordinary RDS job on simulated S3 or an explicitly selected empty trial bucket."""

import json
import os
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

from syft.sync.connections.s3.config import S3ConnectionConfig, prepare_s3_identity
from syft.sync.peers.peer_store import PeerStore
from syft_rds import login_do, login_ds

boto3 = pytest.importorskip("boto3")
ClientError = pytest.importorskip("botocore.exceptions").ClientError

OWNER = "owner@s3.test"
SCIENTIST = "scientist@s3.test"
OBSERVER = "observer@s3.test"
PROFILES = {
    OWNER: "phase1-owner",
    SCIENTIST: "phase1-scientist",
    OBSERVER: "phase1-observer",
}


@contextmanager
def simulated_collaboration(tmp_path, monkeypatch, participant_profiles=PROFILES):
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        bucket = "syft-simulated-trial"
        region = "us-east-1"
        operator = boto3.Session(region_name=region)
        operator.client("s3").create_bucket(Bucket=bucket)
        profiles = []
        roles = {}
        for email, profile in participant_profiles.items():
            role = operator.client("iam").create_role(
                RoleName=profile, Path="/syft/test/", AssumeRolePolicyDocument="{}"
            )["Role"]
            roles[email] = {"role_id": role["RoleId"], "role_arn": role["Arn"]}
            profiles.append(
                f"[profile {profile}]\nrole_arn = {role['Arn']}\n"
                "source_profile = source\nrole_session_name = test-session\n"
            )
        config = tmp_path / "aws-config"
        config.write_text("\n".join(profiles))
        credentials = tmp_path / "aws-credentials"
        credentials.write_text(
            "[source]\naws_access_key_id = mock\naws_secret_access_key = mock\n"
        )
        monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
        yield bucket, region, roles, operator


@contextmanager
def live_collaboration():
    path = os.environ.get("SYFT_S3_TRIAL")
    if not path:
        pytest.skip("Set SYFT_S3_TRIAL to the disposable Terraform trial configuration")
    trial = json.loads(Path(path).read_text())
    operator = boto3.Session(region_name=trial["region"])
    assert (
        not operator.client("s3")
        .list_objects_v2(Bucket=trial["bucket"], MaxKeys=1)
        .get("Contents")
    ), "Use an empty, disposable trial bucket"
    yield trial["bucket"], trial["region"], trial["roles"], operator


def listed_objects(s3, bucket, prefix=""):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return {
        obj["Key"]: obj["ETag"] for page in pages for obj in page.get("Contents", ())
    }


def enrolled_login(bucket, region, roles, tmp_path, monkeypatch):
    """Use a fresh local workspace and retain the roster and recovery keys across logins."""
    monkeypatch.setattr(
        "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
        lambda email: tmp_path / f"SyftBox_{email}",
    )
    members = []
    keys = {}
    for handle in (OWNER, SCIENTIST):
        keys[handle] = tmp_path / f"{handle}.json"
        members.append(
            {
                "id": handle,
                "provider": "aws",
                **roles[handle],
                "key_fingerprint": prepare_s3_identity(handle, keys[handle]),
            }
        )
    roster = tmp_path / "roster.json"
    roster.write_text(json.dumps({"version": 1, "members": members}))

    def login(handle):
        storage = S3ConnectionConfig(
            bucket=bucket, region=region, roster_path=roster, profile=PROFILES[handle]
        )
        login_role = login_do if handle == OWNER else login_ds
        return login_role(handle, key_file=keys[handle], storage=storage, sync=False)

    return login


def assert_denied(s3, bucket, key, owner_prefix):
    with pytest.raises(ClientError) as get:
        s3.get_object(Bucket=bucket, Key=key)
    assert get.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
    with pytest.raises(ClientError) as listing:
        s3.list_objects_v2(Bucket=bucket, Prefix=owner_prefix)
    assert listing.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def assert_incoming_mailbox_read_only(s3, bucket, sender, recipient):
    key = f"pairs/{sender}/{recipient}/scope-check"
    with pytest.raises(ClientError) as write:
        s3.put_object(Bucket=bucket, Key=key, Body=b"synthetic")
    assert write.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
    with pytest.raises(ClientError) as delete:
        s3.delete_object(Bucket=bucket, Key=key)
    assert delete.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def exercise_job(do, ds, restart_ds, tmp_path, s3, bucket):
    ds.add_peer(do.email)
    do.load_peers()
    do.approve_peer_request(ds.email)
    ds.load_peers()
    do.load_peers()
    assert [p.email for p in do.peer_manager.approved_peers] == [ds.email]
    assert [p.email for p in ds.peer_manager.approved_peers] == [do.email]

    private = tmp_path / "private.txt"
    mock = tmp_path / "mock.txt"
    private.write_text(f"private-{uuid4()}")
    mock.write_text("synthetic mock")
    do.create_dataset("trial", mock, private, users=[ds.email])
    ds.sync()
    assert (
        ds.datasets.get("trial", datasite=do.email).mock_files[0].read_text()
        == mock.read_text()
    )

    code = tmp_path / "analysis.py"
    code.write_text(
        "from hashlib import sha256\nfrom pathlib import Path\nimport syft\n"
        "data = Path(syft.resolve_dataset_file_path('trial')).read_bytes()\n"
        "print(sha256(b'private log' + data).hexdigest())\n"
        "Path('outputs/result.txt').write_text(sha256(data).hexdigest())\n"
    )
    ds.submit_python_job(user=do.email, code_path=str(code), job_name="digest")
    mail = [
        key
        for key in listed_objects(s3, bucket, f"pairs/{ds.email}/{do.email}/")
        if "/messages/" in key
    ]
    assert mail
    assert all(
        PeerStore.is_envelope(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        for key in mail
    )
    do.sync()
    ds.sync()
    assert len(do.jobs) == 1
    job = do.jobs[0]
    assert job.status == "pending"

    # Lose the researcher's working directory, retaining only trusted enrollment and keys.
    assert ds.syftbox_folder.is_relative_to(tmp_path)
    ds.syftbox_folder.rename(tmp_path / "lost-researcher-disk")
    ds = restart_ds()
    ds.sync()
    assert ds.datasets.get("trial", datasite=do.email).mock_files[0].exists()
    assert not ds.jobs[0].output_paths

    job.approve()
    do.run_job(job, stream_output=False, sync=True)
    ds.sync()
    assert not ds.jobs[0].output_paths
    do.share_job_results(job, share_outputs_with_submitter=True)
    do.sync()
    ds.sync()
    assert len(do.jobs) == len(ds.jobs) == 1
    result = Path(ds.jobs[0].output_paths[0]).read_text()
    private_bytes = private.read_bytes()
    assert result == sha256(private_bytes).hexdigest()
    private_log = sha256(b"private log" + private_bytes).hexdigest().encode()
    assert private_log in (job.job_review_path / "stdout.txt").read_bytes()
    for name in ("stdout.txt", "stderr.txt"):
        assert not (ds.jobs[0].job_review_path / name).exists()
    for path in ds.syftbox_folder.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert private_bytes not in data and private_log not in data, path

    checkpoint = do.sync_engine.create_checkpoint()
    stored = s3.get_object(Bucket=bucket, Key=f"members/{do.email}/owner/checkpoint")[
        "Body"
    ].read()
    assert PeerStore.is_envelope(stored)
    do.sync_engine._peer_store.verify_message_from_self(stored)
    assert (
        checkpoint.from_compressed_data(
            do.sync_engine._peer_store.decrypt_for_self(stored)
        )
        == checkpoint
    )
    for key in listed_objects(s3, bucket):
        data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert private.read_bytes() not in data
        assert result.encode() not in data
        assert private_log not in data
    return ds


@pytest.mark.parametrize("live", [False, True], ids=["simulated", "live"])
def test_s3_job_and_cold_restart(tmp_path, monkeypatch, live):
    setup = (
        live_collaboration() if live else simulated_collaboration(tmp_path, monkeypatch)
    )
    with setup as (bucket, region, roles, operator):
        login = enrolled_login(bucket, region, roles, tmp_path, monkeypatch)
        s3 = operator.client("s3")
        do = login(OWNER)
        ds = exercise_job(
            do, login(SCIENTIST), lambda: login(SCIENTIST), tmp_path, s3, bucket
        )
        owner_prefix = f"members/{OWNER}/"
        before = listed_objects(s3, bucket, owner_prefix)
        assert before
        if live:
            observer = boto3.Session(
                profile_name=PROFILES[OBSERVER], region_name=region
            )
            assert_denied(
                observer.client("s3"), bucket, next(iter(before)), owner_prefix
            )
            recipient = boto3.Session(
                profile_name=PROFILES[SCIENTIST], region_name=region
            )
            assert_incoming_mailbox_read_only(
                recipient.client("s3"), bucket, OWNER, SCIENTIST
            )
        requests = Counter()
        storage = ds.sync_engine._connection_router.connections.p2p_con.storage

        def count_request(model, **_):
            requests[model.name] += 1

        storage.client.meta.events.register("before-call.s3", count_request)
        ds.sync()
        print(
            f"Idle researcher sync: {sum(requests.values())} S3 requests {dict(requests)}"
        )
        ds.delete_syftbox(broadcast_delete_events=False)
        assert not listed_objects(s3, bucket, f"members/{SCIENTIST}/")
        assert listed_objects(s3, bucket, owner_prefix) == before
