"""Exercise the enclave job API over S3 with a simulated verified boot."""

import hashlib
import json
import os
from pathlib import Path
import time
from uuid import uuid4

import pytest

from syft.sync.connections.s3.config import S3ConnectionConfig, prepare_s3_identity
from syft.sync.peers.peer_store import PeerStore
from syft_enclaves import SyftEnclaveClient, login_do, login_ds
from syft_enclaves.attestation.nitro import NitroAppraisalPolicy
from tests.aws.test_s3_collaboration import listed_objects, simulated_collaboration

GUEST = "enclave@nitro.test"
OWNERS = ("alice@nitro.test", "bob@nitro.test")
DS = "scientist@nitro.test"
PROFILES = {email: email.partition("@")[0] for email in (GUEST, DS, *OWNERS)}
POLICY = "8" * 64


def pair(requester, approver):
    requester.add_peer(approver.email)
    approver.load_peers()
    approver.approve_peer_request(requester.email)
    requester.load_peers()
    approver.load_peers()


def enrolled_clients(tmp_path, bucket, region, roles):
    roster = tmp_path / "roster.json"
    members = []
    for handle in PROFILES:
        member = {"id": handle, "provider": "aws", **roles[handle]}
        if handle == GUEST:
            member["nitro_policy_sha256"] = POLICY
        else:
            member["key_fingerprint"] = prepare_s3_identity(handle, tmp_path / handle)
        members.append(member)
    roster.write_text(json.dumps({"version": 1, "members": members}))

    def storage(handle):
        return S3ConnectionConfig(
            roster_path=roster, bucket=bucket, region=region, profile=PROFILES[handle]
        )

    guest = SyftEnclaveClient.for_enclave(
        GUEST, data_owners=list(OWNERS), storage=storage(GUEST)
    )
    participants = []
    for handle in (*OWNERS, DS):
        login = login_ds if handle == DS else login_do
        client = login(
            handle, key_file=tmp_path / handle, storage=storage(handle), sync=False
        )
        peering = client._rds.peer_manager.authenticated_peering
        peering.accept_nitro_attestation(
            GUEST,
            peering.begin_nitro_attestation(GUEST),
            guest._rds.peer_manager.peer_store.get_public_bundle(),
            POLICY,
            time.time() + 300,
        )
        pair(client, guest)
        participants.append(client)
    return guest, *participants


def share_inputs(tmp_path, owners, ds, guest_email):
    markers = []
    for owner in owners:
        sources = tmp_path / f"{owner.email}-inputs"
        sources.mkdir()
        mock, private = sources / "mock.txt", sources / "private.txt"
        marker = uuid4().hex
        mock.write_text("synthetic preview")
        private.write_text(marker)
        owner.create_dataset("input", mock, private, users=[ds.email, guest_email])
        owner.share_private_dataset("input", guest_email)
        owner.sync()
        markers.append(marker)
    return markers


def submit_analysis(tmp_path, owners, ds, guest_email):
    script = tmp_path / "analysis.py"
    script.write_text(
        "from hashlib import sha256\nfrom pathlib import Path\nimport syft\nimport yaml\n"
        f"owners = {list(owners)!r}\n"
        "data = ''.join(Path(syft.resolve_dataset_file_path('input', owner_email=e)).read_text() for e in owners)\n"
        "print(data)\n"
        "Path('outputs/result.txt').write_text(yaml.safe_dump({'digest':sha256(data.encode()).hexdigest()}))\n"
    )
    ds.submit_python_job(
        guest_email,
        str(script),
        "digest",
        dependencies=["pyyaml"],
        datasets={email: ["input"] for email in owners},
        share_files={"stdout.txt": [owners[0]]},
    )


def check_results(ds, alice, bob, combined):
    assert len(ds.jobs["digest"].output_paths) == 1
    expected = hashlib.sha256(combined.encode()).hexdigest()
    assert expected in ds.jobs["digest"].output_paths[0].read_text()
    assert combined in (alice.jobs["digest"].job_review_path / "stdout.txt").read_text()
    for client in (ds, bob):
        assert not (client.jobs["digest"].job_review_path / "stdout.txt").exists()
    return expected


def check_storage(s3, bucket, markers, expected):
    for key in listed_objects(s3, bucket):
        data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        if "/messages/" in key:
            assert PeerStore.is_envelope(data), key
        assert all(value.encode() not in data for value in (*markers, expected)), key


def capture_message_uploads(client, directory):
    """Save the synthetic sender's outgoing SDK bodies before TLS, without headers."""
    directory.mkdir(parents=True)
    storage = client._rds.peer_manager.authenticated_peering.storage

    def capture(params, **_):
        if "/messages/" in params["Key"]:
            name = hashlib.sha256(params["Key"].encode()).hexdigest()
            (directory / name).write_bytes(params["Body"])

    storage.client.meta.events.register("before-parameter-build.s3.PutObject", capture)


def check_uploads(clients, capture_dir, markers, expected):
    for client in clients:
        uploads = list((capture_dir / client.email).iterdir())
        assert uploads
        for upload in uploads:
            body = upload.read_bytes()
            assert PeerStore.is_envelope(body)
            assert all(item.encode() not in body for item in (*markers, expected))


def check_tampering(alice, ds):
    probe = b"synthetic authenticated delivery check"
    sample = alice._rds.peer_manager.peer_store.encrypt(ds.email, probe)
    store = ds._rds.peer_manager.peer_store
    store.verify_message(alice.email, sample)
    assert store.decrypt(alice.email, sample) == probe
    changed = sample[:-1] + bytes([sample[-1] ^ 1])
    with pytest.raises(ValueError):
        store.decrypt(alice.email, changed)


def test_two_owner_s3_job(tmp_path, monkeypatch, capfd):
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
        guest, alice, bob, ds = enrolled_clients(tmp_path, bucket, region, roles)
        capture_dir = tmp_path / "captured-application-messages"
        for client in (alice, bob, ds):
            capture_message_uploads(client, capture_dir / client.email)
        for owner in (alice, bob):
            pair(ds, owner)
        markers = share_inputs(tmp_path, (alice, bob), ds, GUEST)
        guest.sync()
        ds.sync()
        assert len(ds.datasets.get_all()) == 2
        submit_analysis(tmp_path, OWNERS, ds, GUEST)
        guest.sync()
        guest.receive_jobs()
        alice.sync()
        bob.sync()
        alice.approve_job(alice.jobs["digest"])
        guest.sync()
        guest.run_jobs(stream_output=False)
        assert guest.jobs["digest"].status == "pending"
        bob.approve_job(bob.jobs["digest"])
        guest.sync()
        assert guest.jobs["digest"].status == "approved"
        approved_code = (
            guest.jobs["digest"].job_submission_path / "code" / "analysis.py"
        )
        original = approved_code.read_bytes()
        approved_code.write_bytes(original + b"\n# Edited submission\n")
        assert guest.jobs["digest"].status == "pending"
        approved_code.write_bytes(original)
        guest.run_jobs(stream_output=False)
        guest.distribute_results()
        for client in (ds, alice, bob):
            client.sync()
        assert guest.jobs["digest"].status == "done"
        combined = "".join(markers)
        expected = check_results(ds, alice, bob, combined)
        output = capfd.readouterr()
        assert combined not in output.out + output.err
        check_uploads((alice, bob, ds), capture_dir, markers, expected)
        check_tampering(alice, ds)
        check_storage(operator.client("s3"), bucket, markers, expected)


def verified_participant(trial, handle):
    enrollment = trial["participants"][handle]
    login = login_do if handle in trial["owners"] else login_ds
    storage = S3ConnectionConfig(
        region=trial["region"],
        bucket=trial["bucket"],
        profile=enrollment["profile"],
        roster_path=enrollment["roster"],
    )
    client = login(handle, storage=storage, key_file=enrollment["key"], sync=False)
    policy = NitroAppraisalPolicy.model_validate_json(
        Path(enrollment["policy"]).read_bytes()
    )
    assert policy.expected_email == trial["guest"] and set(
        policy.expected_data_owners
    ) == set(trial["owners"])
    result = client.attest_nitro_peer(
        trial["guest"],
        endpoint=trial["endpoint"],
        policy=policy,
        kms_profile=enrollment.get("kms_profile"),
    )
    assert result.verified_key_bundle and result.all_passed()
    return client


def test_live_nitro_job(tmp_path, monkeypatch):
    """Run against a disposable deployed runner with three real participant profiles."""
    config_path = os.environ.get("SYFT_NITRO_TRIAL")
    if not config_path:
        pytest.skip("Set SYFT_NITRO_TRIAL to the local trial configuration")
    boto3 = pytest.importorskip("boto3")
    trial = json.loads(Path(config_path).read_text())
    monkeypatch.setattr(
        "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
        lambda email: tmp_path / f"SyftBox-{email}",
    )
    guest = trial["guest"]
    owners = trial["owners"]
    clients = []
    for handle in [*owners, trial["researcher"]]:
        client = verified_participant(trial, handle)
        client.add_peer(guest)
        clients.append(client)
    alice, bob, ds = clients
    capture_dir = tmp_path / "captured-application-messages"
    for client in clients:
        capture_message_uploads(client, capture_dir / client.email)
        client.wait_until_peered(guest, timeout=90, poll_interval=2)
    for owner in (alice, bob):
        pair(ds, owner)
    markers = share_inputs(tmp_path, (alice, bob), ds, guest)
    ds.sync()
    assert len(ds.datasets.get_all()) == 2
    submit_analysis(tmp_path, owners, ds, guest)
    wait = {"timeout": 90, "poll_interval": 2}
    alice.approve_job(
        alice.wait_until_has_job("digest", where=lambda j: j.can_approve, **wait)
    )
    bob_job = bob.wait_until_has_job("digest", where=lambda j: j.can_approve, **wait)
    assert bob_job.status == "pending"
    bob.approve_job(bob_job)
    ds.wait_until_has_job(
        "digest", where=lambda j: j.status == "done" and bool(j.output_paths), **wait
    )
    alice.wait_until_has_job(
        "digest", where=lambda j: (j.job_review_path / "stdout.txt").exists(), **wait
    )
    bob.sync()
    expected = check_results(ds, alice, bob, "".join(markers))
    check_uploads(clients, capture_dir, markers, expected)
    check_tampering(alice, ds)
    s3 = boto3.Session(region_name=trial["region"]).client("s3")
    check_storage(s3, trial["bucket"], markers, expected)

    # A private share is deliberately absent from the owner's normal scan.
    # Logging back in must preserve the source needed to provision a new guest.
    for handle, marker in zip(owners, markers, strict=True):
        owner = verified_participant(trial, handle)
        owner.sync()
        files = owner.datasets.get_private_dataset_files("input", protocol_version="0")
        assert marker.encode() in files.values()
        owner.share_private_dataset("input", guest)
