"""Exercise the enclave job API over S3 with a simulated verified boot."""

import hashlib
import json
import os
from pathlib import Path
import time
from uuid import uuid4

import pytest
import requests

from syft.sync.connections.s3.config import S3ConnectionConfig, prepare_s3_identity
from syft.sync.connections.exceptions import ConnectionUnavailableError
from syft.sync.connections.s3.nitro import boot_key_digest
from syft.sync.peers.exceptions import SyftPeerNotReadyError
from syft.sync.peers.peer_store import PeerStore
from syft_enclaves import SyftEnclaveClient, login_do, login_ds
from syft_enclaves.attestation import AttestationError
from syft_enclaves.attestation.nitro import NitroAppraisalPolicy, fetch_nitro_evidence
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


def enrolled_clients(tmp_path, bucket, region, roles, *, owners=OWNERS):
    roster = tmp_path / "roster.json"
    members = []
    for handle, role in roles.items():
        member = {"id": handle, "provider": "aws", **role}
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
        GUEST, data_owners=list(owners), storage=storage(GUEST)
    )
    participants = []
    for handle in (*owners, DS):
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


def check_results(ds, owners, combined):
    log_reader, *other_owners = owners
    assert len(ds.jobs["digest"].output_paths) == 1
    expected = hashlib.sha256(combined.encode()).hexdigest()
    assert expected in ds.jobs["digest"].output_paths[0].read_text()
    log_path = log_reader.jobs["digest"].job_review_path / "stdout.txt"
    assert combined in log_path.read_text()
    for client in (ds, *other_owners):
        assert not (client.jobs["digest"].job_review_path / "stdout.txt").exists()
    return expected


def check_storage(s3, bucket, markers, expected):
    inspected_messages = 0
    for key in listed_objects(s3, bucket):
        try:
            with s3.get_object(Bucket=bucket, Key=key)["Body"] as body:
                data = body.read()
        except s3.exceptions.NoSuchKey:
            # The active guest can acknowledge and retire an object after listing.
            continue
        if "/messages/" in key:
            assert PeerStore.is_envelope(data), key
            inspected_messages += 1
        assert all(value.encode() not in data for value in (*markers, expected)), key
    assert inspected_messages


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


@pytest.mark.parametrize(
    "owner_handles", [OWNERS[:1], OWNERS], ids=["one-owner", "two-owners"]
)
def test_s3_job_requires_each_owner(tmp_path, monkeypatch, capfd, owner_handles):
    monkeypatch.setattr(
        "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
        lambda email: tmp_path / f"SyftBox-{email}",
    )
    profiles = {handle: PROFILES[handle] for handle in (GUEST, DS, *owner_handles)}
    with simulated_collaboration(tmp_path, monkeypatch, profiles) as (
        bucket,
        region,
        roles,
        operator,
    ):
        guest, *owners, ds = enrolled_clients(
            tmp_path, bucket, region, roles, owners=owner_handles
        )
        clients = (*owners, ds)
        capture_dir = tmp_path / "captured-application-messages"
        for client in clients:
            capture_message_uploads(client, capture_dir / client.email)
        for owner in owners:
            pair(ds, owner)
        markers = share_inputs(tmp_path, owners, ds, GUEST)
        guest.sync()
        ds.sync()
        assert len(ds.datasets.get_all()) == len(owners)
        submit_analysis(tmp_path, owner_handles, ds, GUEST)
        guest.sync()
        guest.receive_jobs()
        for owner in owners:
            guest.run_jobs(stream_output=False)
            assert guest.jobs["digest"].status == "pending"
            owner.sync()
            owner.approve_job(owner.jobs["digest"])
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
        for client in clients:
            client.sync()
        assert guest.jobs["digest"].status == "done"
        combined = "".join(markers)
        expected = check_results(ds, owners, combined)
        output = capfd.readouterr()
        assert combined not in output.out + output.err
        check_uploads(clients, capture_dir, markers, expected)
        check_tampering(owners[0], ds)
        check_storage(operator.client("s3"), bucket, markers, expected)


def trial_policy(trial, handle):
    enrollment = trial["participants"][handle]
    policy = NitroAppraisalPolicy.model_validate_json(
        Path(enrollment["policy"]).read_bytes()
    )
    assert policy.expected_email == trial["guest"] and set(
        policy.expected_data_owners
    ) == set(trial["owners"])
    return policy


def attest_guest(client, trial, policy):
    result = client.attest_nitro_peer(
        trial["guest"],
        endpoint=trial["endpoint"],
        policy=policy,
        kms_profile=trial["participants"][client.email].get("kms_profile"),
    )
    assert result.verified_key_bundle and result.all_passed()
    return boot_key_digest(result.verified_key_bundle)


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
    attest_guest(client, trial, trial_policy(trial, handle))
    return client


def test_queued_approval_requires_new_guest_review(tmp_path, monkeypatch):
    monkeypatch.setenv("PRE_SYNC", "false")
    monkeypatch.setattr(
        "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
        lambda email: tmp_path / f"SyftBox-{email}",
    )
    with simulated_collaboration(tmp_path, monkeypatch, PROFILES) as (
        bucket,
        region,
        roles,
        _,
    ):
        guest, alice, bob, ds = enrolled_clients(tmp_path, bucket, region, roles)
        for owner in (alice, bob):
            pair(ds, owner)
        markers = share_inputs(tmp_path, (alice, bob), ds, GUEST)
        guest.sync()
        ds.sync()
        submit_analysis(tmp_path, OWNERS, ds, GUEST)
        guest.sync()
        guest.receive_jobs()
        alice.sync()
        ds.sync()
        old_review = alice.jobs["digest"]
        pending_job = ds.jobs["digest"]

        # The owner reviewed boot A, but its consent never reached the mailbox.
        def offline(*args, **kwargs):
            raise ConnectionUnavailableError("offline")

        storage = alice._rds.peer_manager.authenticated_peering.storage
        with monkeypatch.context() as patch:
            patch.setattr(storage, "put_once", offline)
            with pytest.raises(ConnectionUnavailableError):
                alice.approve_job(old_review)
        assert (
            alice._rds.sync_engine.datasite_watcher_syncer.send_queue.recipients()
            == [GUEST]
        )
        guest = SyftEnclaveClient.for_enclave(
            GUEST,
            data_owners=list(OWNERS),
            storage=S3ConnectionConfig(
                roster_path=tmp_path / "roster.json",
                bucket=bucket,
                region=region,
                profile=PROFILES[GUEST],
            ),
        )
        bundle = guest._rds.peer_manager.peer_store.get_public_bundle()
        for client in (ds, alice, bob):
            peering = client._rds.peer_manager.authenticated_peering
            peering.accept_nitro_attestation(
                GUEST,
                peering.begin_nitro_attestation(GUEST),
                bundle,
                POLICY,
                time.time() + 300,
            )
            pair(client, guest)
        assert not old_review.can_approve
        assert not alice.jobs["digest"].can_approve
        with pytest.raises(PermissionError, match="boot changed"):
            alice.approve_job(old_review)
        for owner in (alice, bob):
            owner.share_private_dataset("input", GUEST)
        ds.reprovision_pending_job(pending_job)
        guest.sync()
        guest.receive_jobs()
        # Process the old queued consent after boot B distributed the exact same job.
        alice.sync()
        bob.sync()
        bob.approve_job(bob.jobs["digest"])
        guest.sync()
        assert guest.jobs["digest"].status == "pending"
        assert not guest.read_permissions_to_share(guest.jobs["digest"])
        alice.approve_job(alice.jobs["digest"])
        guest.sync()
        assert guest.jobs["digest"].status == "approved"
        guest.run_jobs(stream_output=False)
        assert guest.jobs["digest"].status == "done"
        guest.distribute_results()
        for client in (alice, bob, ds):
            client.sync()
        check_results(ds, (alice, bob), "".join(markers))


def wait_for_new_boot(client, trial, old_boot):
    deadline = time.monotonic() + 420
    while time.monotonic() < deadline:
        try:
            # Discovery never installs a key. The sender issues another
            # independent challenge and verifies the report before trusting it.
            evidence = fetch_nitro_evidence(trial["endpoint"], os.urandom(32))
            if boot_key_digest(evidence.metadata["claims"]["key_bundle"]) != old_boot:
                boot = attest_guest(client, trial, trial_policy(trial, client.email))
                if boot != old_boot:
                    return boot
        except requests.HTTPError as error:
            if error.response.status_code not in {502, 503, 504}:
                raise
        except (requests.ConnectionError, requests.Timeout):
            pass
        time.sleep(3)
    pytest.fail("Timed out waiting for a verified replacement Nitro boot")


def reprovision_live_job(trial, clients):
    """Pause for an operator-triggered restart, then use the new attested keys."""
    alice, bob, ds = clients
    guest = trial["guest"]
    job = ds.wait_until_has_job("digest", status="pending", timeout=90, poll_interval=2)
    original = alice.jobs["digest"]
    policy = trial_policy(trial, alice.email)
    old_boot = attest_guest(alice, trial, policy)
    wrong_pcr = ("f" if policy.expected_pcr17[0] != "f" else "e") * 96
    with pytest.raises(AttestationError):
        attest_guest(
            alice, trial, policy.model_copy(update={"expected_pcr17": wrong_pcr})
        )
    with pytest.raises(SyftPeerNotReadyError):
        alice.share_private_dataset("input", guest)
    with Path(trial["restart_signal"]).open("x") as ready:
        ready.write(old_boot)
    boots = {wait_for_new_boot(client, trial, old_boot) for client in clients}
    assert len(boots) == 1
    with pytest.raises(PermissionError, match="boot changed"):
        alice.approve_job(original)
    for client in clients:
        client.add_peer(guest)
    for client in clients:
        client.wait_until_peered(guest, timeout=120, poll_interval=2)
    alice.sync()  # Delivers the retained private share to the replacement.
    bob.share_private_dataset("input", guest)
    path = job.code_dir / "analysis.py"
    approved = path.read_bytes()
    try:
        path.write_bytes(approved + b"\n# Edited after the first review\n")
        with pytest.raises(ValueError):
            ds.reprovision_pending_job(job)
    finally:
        path.write_bytes(approved)
    ds.reprovision_pending_job(job)
    fresh = alice.wait_until_has_job(
        "digest", where=lambda j: j.can_approve, timeout=120, poll_interval=2
    )
    assert fresh.approval_dir != original.approval_dir
    for client in clients:
        assert attest_guest(client, trial, trial_policy(trial, client.email)) in boots
    alice.approve_job(fresh)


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
    if trial.get("restart_signal"):
        reprovision_live_job(trial, clients)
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
    expected = check_results(ds, (alice, bob), "".join(markers))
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
