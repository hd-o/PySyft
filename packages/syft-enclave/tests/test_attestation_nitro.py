"""Verify real COSE signatures on synthetic documents, without AWS hardware."""

import base64
import copy
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.x509.oid import NameOID

from syft.sync.peers.peer_store import PeerStore
from syft.version import SYFT_VERSION
from syft_enclaves.attestation import nitro
from syft_enclaves.attestation.claims import build_claims, claims_digest
from syft_enclaves.attestation.envelope import NITRO_FORMAT, AttestationEvidence
from syft_enclaves.attestation.result import AttestationError
from syft_enclaves.client import SyftEnclaveClient
from syft_enclaves.evidence import nitro as nitro_guest

cbor = pytest.importorskip("cbor2")
pytest.importorskip("OpenSSL")

EMAIL = "enclave@example.org"
OWNERS = ("a@example.org", "b@example.org")
PCR17 = "3d" * 48
KMS_ARN = "arn:aws:kms:us-east-1:123456789012:key/00000000-1111-2222-3333-444444444444"


def cert(name, key, ca, signer=None, issuer=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(minutes=10))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(signer or key, hashes.SHA384())
    )


def signed_evidence(document, signer, claims):
    protected = cbor.dumps({1: -35})
    payload = cbor.dumps(document)
    digest = cbor.dumps(["Signature1", protected, b"", payload])
    r, s = utils.decode_dss_signature(signer.sign(digest, ec.ECDSA(hashes.SHA384())))
    signature = r.to_bytes(48, "big") + s.to_bytes(48, "big")
    cose = cbor.dumps(cbor.CBORTag(18, [protected, {}, payload, signature]))
    return AttestationEvidence(
        kind="nitro",
        format=NITRO_FORMAT,
        body=base64.b64encode(cose).decode(),
        metadata={"claims": claims},
    )


@pytest.fixture
def trial(tmp_path, monkeypatch):
    root_key = ec.generate_private_key(ec.SECP384R1())
    root = cert("test root", root_key, True)
    root_path = tmp_path / "test-root.pem"
    root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(nitro, "ROOT_CERT", root_path)
    signer = ec.generate_private_key(ec.SECP384R1())
    leaf = cert("test module", signer, False, root_key, root)
    store = PeerStore.create(email=EMAIL, keys_path=tmp_path / "keyfile")
    claims = build_claims(EMAIL, list(OWNERS), SYFT_VERSION, store.get_public_bundle())
    policy = nitro.NitroAppraisalPolicy(
        kms_key_arn=KMS_ARN,
        expected_email=EMAIL,
        expected_data_owners=OWNERS[::-1],
        expected_pcr17=PCR17,
    )
    nonce = os.urandom(32)
    document = {
        "module_id": "synthetic-nitro-sandbox",
        "digest": "SHA384",
        "timestamp": int(time.time() * 1000),
        "certificate": leaf.public_bytes(serialization.Encoding.DER),
        "cabundle": [root.public_bytes(serialization.Encoding.DER)],
        "nonce": nonce,
        "user_data": bytes.fromhex(claims_digest(claims)),
        "public_key": rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "pcrs": {0: os.urandom(48), 8: os.urandom(48), 17: bytes.fromhex(PCR17)},
    }
    kms = Mock()
    statements = [
        {
            "Principal": "*",
            "Resource": "*",
            "Effect": "Deny",
            "Action": "kms:GenerateDataKey",
            "Condition": {"StringNotEqualsIgnoreCase": {condition: value}},
        }
        for condition, value in {
            "kms:RecipientAttestation:PCR8:ServiceName": "ecs.amazonaws.com",
            "kms:RecipientAttestation:PCR17": PCR17,
        }.items()
    ]
    kms.get_key_policy.return_value = {"Policy": json.dumps({"Statement": statements})}
    kms.generate_data_key.return_value = {
        "KeyId": KMS_ARN,
        "CiphertextForRecipient": b"wrapped",
    }
    return document, signer, claims, policy, nonce, kms


def test_owner_checks_same_report_with_kms(trial):
    document, signer, claims, policy, challenge, kms = trial
    evidence = signed_evidence(document, signer, claims)
    result = nitro.verify_nitro_evidence(
        evidence, policy=policy, challenge=challenge, kms_client=kms
    )
    assert result.verified_key_bundle == claims["key_bundle"]
    assert time.time() < result.expires_at <= time.time() + nitro.REPORT_MAX_AGE_SECONDS
    assert kms.generate_data_key.call_args.kwargs["Recipient"][
        "AttestationDocument"
    ] == base64.b64decode(evidence.body)


@pytest.mark.parametrize(
    "change",
    [
        "stale",
        "future",
        "replayed",
        "debug",
        "policy",
        "owner",
        "keys",
        "signature",
        "root",
        "claims",
    ],
)
def test_invalid_report_never_reaches_kms(trial, change):
    document, signer, claims, policy, challenge, kms = trial
    if change == "stale":
        document["timestamp"] -= 310_000
    elif change == "future":
        document["timestamp"] += 310_000
    elif change == "replayed":
        challenge = os.urandom(32)
    elif change == "debug":
        document["pcrs"][0] = bytes(48)
    elif change == "policy":
        document["pcrs"][17] = os.urandom(48)
    elif change == "owner":
        claims["data_owners"].pop()
        document["user_data"] = bytes.fromhex(claims_digest(claims))
    elif change == "keys":
        claims["key_bundle"]["identity"] = "another@example.org"
        document["user_data"] = bytes.fromhex(claims_digest(claims))
    elif change == "signature":
        signer = ec.generate_private_key(ec.SECP384R1())
    elif change == "root":
        document["cabundle"][0] = document["certificate"]
    elif change == "claims":
        claims["key_bundle"]["verificationMethod"] = []
    with pytest.raises(AttestationError):
        nitro.verify_nitro_evidence(
            signed_evidence(document, signer, claims),
            policy=policy,
            challenge=challenge,
            kms_client=kms,
        )
    kms.generate_data_key.assert_not_called()


@pytest.mark.parametrize(
    "change", ["unrestricted", "wrong_signer", "wrong_key", "plaintext", "kms_denial"]
)
def test_owner_refuses_unverified_guest_signer(trial, change):
    document, signer, claims, policy, challenge, kms = trial
    if change == "unrestricted":
        kms.get_key_policy.return_value = {"Policy": '{"Statement":[]}'}
    elif change == "wrong_signer":
        kms.get_key_policy.return_value["Policy"] = kms.get_key_policy.return_value[
            "Policy"
        ].replace("ecs.amazonaws.com", "another.amazonaws.com")
    elif change == "wrong_key":
        kms.generate_data_key.return_value["KeyId"] = "another key"
    elif change == "plaintext":
        kms.generate_data_key.return_value["Plaintext"] = b"unrestricted"
    else:
        kms.generate_data_key.side_effect = RuntimeError("denied")
    with pytest.raises(AttestationError):
        nitro.verify_nitro_evidence(
            signed_evidence(document, signer, claims),
            policy=policy,
            challenge=challenge,
            kms_client=kms,
        )


@pytest.mark.parametrize("kms_profile", [None, "owner-verifier"])
def test_public_client_installs_only_challenged_bundle(trial, monkeypatch, kms_profile):
    document, signer, claims, policy, challenge, kms = trial
    rds = Mock()
    rds.sync_engine.config.connection_router_config.p2p_con.profile = "s3-member"
    peering = rds.peer_manager.authenticated_peering
    peering.begin_nitro_attestation.return_value = challenge
    monkeypatch.setattr(
        "syft_enclaves.client.fetch_nitro_evidence",
        lambda endpoint, nonce: signed_evidence(document, signer, claims),
    )
    sdk = Mock()
    sdk.Session.return_value.client.return_value = kms
    monkeypatch.setattr("syft_enclaves.client.require", lambda *a, **kw: sdk)
    client = SyftEnclaveClient(rds)
    result = client.attest_nitro_peer(
        EMAIL, endpoint="http://test", policy=policy, kms_profile=kms_profile
    )
    sdk.Session.assert_called_once_with(profile_name=kms_profile or "s3-member")
    kms.get_key_policy.assert_called_once_with(KeyId=KMS_ARN, PolicyName="default")
    assert kms.generate_data_key.call_args.kwargs["KeyId"] == KMS_ARN
    peering.accept_nitro_attestation.assert_called_once_with(
        EMAIL, challenge, claims["key_bundle"], policy.sha256, result.expires_at
    )
    peering.reset_mock()
    peering.begin_nitro_attestation.return_value = os.urandom(32)
    with pytest.raises(AttestationError):
        client.attest_nitro_peer(EMAIL, endpoint="http://test", policy=policy)
    peering.accept_nitro_attestation.assert_not_called()


def test_guest_commits_claims_and_owner_challenge(trial, monkeypatch):
    _, _, claims, _, challenge, _ = trial
    collect = Mock(return_value=b"report")
    monkeypatch.setattr(nitro_guest, "_request_document", collect)
    evidence = nitro_guest.NitroProvider().collect(claims, challenge=challenge)
    collect.assert_called_once_with(challenge, bytes.fromhex(claims_digest(claims)))
    assert evidence.metadata == {"claims": claims}
    assert base64.b64decode(evidence.body) == b"report"


@pytest.mark.parametrize(
    "invalid",
    ["missing", "stale", "replayed", "debug", "measurement", "roster", "keys"],
)
def test_rejected_attestation_blocks_public_private_share(
    trial, invalid, tmp_path, monkeypatch, private_dataset_dir
):
    """An earlier successful binding cannot authorize a share after any failed challenge."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3]))
    from syft.sync.connections.s3.config import S3ConnectionConfig, prepare_s3_identity
    from syft.sync.peers.exceptions import SyftPeerNotReadyError
    from syft_enclaves import login_do
    from tests.aws.test_s3_collaboration import listed_objects, simulated_collaboration
    from tests.aws.test_nitro_job import pair

    document, signer, other_claims, policy, _, kms = trial
    profiles = {EMAIL: "enclave", OWNERS[0]: "owner-a", OWNERS[1]: "owner-b"}
    monkeypatch.setenv("PRE_SYNC", "false")
    monkeypatch.setattr(
        "syft.sync.syftbox_manager.get_jupyter_default_syftbox_folder",
        lambda email: tmp_path / email,
    )
    with simulated_collaboration(tmp_path, monkeypatch, profiles) as (
        bucket,
        region,
        roles,
        operator,
    ):
        roster = tmp_path / "roster.json"
        members = [
            {
                "id": EMAIL,
                "provider": "aws",
                **roles[EMAIL],
                "nitro_policy_sha256": policy.sha256,
            }
        ]
        for email in OWNERS:
            members.append(
                {
                    "id": email,
                    "provider": "aws",
                    **roles[email],
                    "key_fingerprint": prepare_s3_identity(email, tmp_path / email),
                }
            )
        roster.write_text(json.dumps({"version": 1, "members": members}))

        def storage(email):
            return S3ConnectionConfig(
                bucket=bucket,
                region=region,
                roster_path=roster,
                profile=profiles[email],
            )

        owner = login_do(
            OWNERS[0],
            storage=storage(OWNERS[0]),
            key_file=tmp_path / OWNERS[0],
            sync=False,
        )
        guest = SyftEnclaveClient.for_enclave(
            EMAIL, data_owners=list(OWNERS), storage=storage(EMAIL)
        )
        bundle = guest._rds.peer_manager.peer_store.get_public_bundle()
        claims = build_claims(EMAIL, list(OWNERS), SYFT_VERSION, bundle)
        # Mock only the HTTP peer and KMS. Peering, verifier, durable queues
        # and all five S3 connections are the production implementations.
        sdk = Mock()
        sdk.Session.return_value.client.return_value = kms
        monkeypatch.setattr("syft_enclaves.client.require", lambda *args, **kwargs: sdk)
        reports = []
        mode = "valid"

        def report(url, *, params, **_):
            response = requests.Response()
            response.url = url
            response.status_code = 503 if mode == "missing" else 200
            response._content_consumed = True
            if mode == "missing":
                response._content = b""
                return response
            if mode == "replayed":
                response._content = reports[-1]
                return response
            doc = copy.deepcopy(document)
            committed = copy.deepcopy(claims)
            doc["nonce"] = bytes.fromhex(params["nonce"])
            if mode == "stale":
                doc["timestamp"] -= (nitro.REPORT_MAX_AGE_SECONDS + 1) * 1000
            elif mode == "debug":
                doc["pcrs"][0] = bytes(48)
            elif mode == "measurement":
                doc["pcrs"][17] = b"m" * 48
            elif mode == "roster":
                committed["data_owners"] = [OWNERS[0]]
            doc["user_data"] = bytes.fromhex(claims_digest(committed))
            if mode == "keys":
                # A different real bundle for the same handle, substituted
                # outside the signed document's commitment.
                committed["key_bundle"] = other_claims["key_bundle"]
            envelope = signed_evidence(doc, signer, committed)
            response._content = json.dumps(
                {"evidence": envelope.to_version_field()}
            ).encode()
            reports.append(response._content)
            return response

        monkeypatch.setattr(nitro.requests, "get", report)

        def attest():
            return owner.attest_nitro_peer(
                EMAIL, endpoint="https://synthetic.invalid", policy=policy
            )

        assert attest().verified_key_bundle == bundle
        pair(owner, guest)
        private, mock = tmp_path / "private.txt", tmp_path / "mock.txt"
        private.write_bytes(os.urandom(32))
        mock.write_text("shareable preview")
        owner.create_dataset("guarded", mock, private, users=[])
        s3 = operator.client("s3")

        def mailbox():
            objects = listed_objects(s3, bucket, f"pairs/{owner.email}/{guest.email}/")
            return {key: etag for key, etag in objects.items() if "/messages/" in key}

        before = mailbox()
        mode = invalid
        error = requests.HTTPError if invalid == "missing" else AttestationError
        with pytest.raises(error):
            attest()
        assert mailbox() == before
        with pytest.raises(SyftPeerNotReadyError):
            owner.share_private_dataset("guarded", guest.email)
        assert mailbox() == before
        owner.sync()
        assert mailbox() == before
        assert (
            private_dataset_dir(guest._rds.syftbox_folder, owner.email, "guarded")
            is None
        )
        mode = "valid"
        assert attest().verified_key_bundle == bundle
        owner.sync()
        assert set(mailbox()) - set(before)
        guest.sync()
        received = private_dataset_dir(
            guest._rds.syftbox_folder, owner.email, "guarded"
        )
        assert (received / "private.txt").read_bytes() == private.read_bytes()


def test_verified_roster_snapshot_drives_guest_login(tmp_path, monkeypatch):
    import hashlib
    from syft_enclaves import bootstrap
    from syft_enclaves.settings import EnclaveSettings

    roster = {
        "version": 1,
        "members": [
            {
                "id": EMAIL,
                "role_id": "N1",
                "provider": "aws",
                "role_arn": "arn:aws:iam::123456789012:role/enclave",
                "nitro_policy_sha256": "0" * 64,
            },
            *[
                {
                    "id": handle,
                    "role_id": f"DO{i}",
                    "provider": "aws",
                    "role_arn": f"arn:aws:iam::123456789012:role/owner{i}",
                    "key_fingerprint": f"{i + 1:064x}",
                }
                for i, handle in enumerate(OWNERS)
            ],
        ],
    }
    source = tmp_path / "original.json"
    destination = tmp_path / "guest-private" / "roster.json"
    raw = json.dumps(roster).encode()
    source.write_bytes(raw)
    monkeypatch.setattr(bootstrap, "VERIFIED_ROSTER", destination)
    settings = EnclaveSettings(
        email=EMAIL,
        data_owners=list(OWNERS),
        attestation_provider="nitro",
        require_tee=True,
        roster_sha256=hashlib.sha256(raw).hexdigest(),
        storage={"bucket": "test-bucket", "region": "us-east-1", "roster_path": source},
    )
    storage = bootstrap.verified_nitro_storage(settings)
    assert storage.roster_path == destination
    source.write_bytes(raw.replace(b"DO0", b"BAD"))
    assert storage.load_roster().aws_members[OWNERS[0]].role_id == "DO0"
    with pytest.raises(ValueError, match="differs"):
        bootstrap.verified_nitro_storage(settings)


def test_challenge_endpoint_uses_only_guest_claims(trial, monkeypatch):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "docker"))
    import attestation_server

    _, _, claims, _, challenge, _ = trial
    provider = nitro_guest.NitroProvider()
    monkeypatch.setattr(attestation_server, "_detect_provider", lambda: provider)
    monkeypatch.setattr(attestation_server, "read_claims", lambda: None)
    assert attestation_server.attestation(challenge.hex()).status_code == 503
    assert attestation_server.attestation("abcd").status_code == 400
    collect = Mock(return_value=b"fresh document")
    monkeypatch.setattr(nitro_guest, "_request_document", collect)
    monkeypatch.setattr(attestation_server, "read_claims", lambda: claims)
    evidence = AttestationEvidence.model_validate(
        attestation_server.attestation(challenge.hex())["evidence"]
    )
    assert evidence.metadata == {"claims": claims}
    collect.assert_called_once_with(challenge, bytes.fromhex(claims_digest(claims)))


def test_health_waits_for_guest_claims_and_nsm(monkeypatch):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "docker"))
    import attestation_server

    monkeypatch.setenv("SYFT_ENCLAVE_ATTESTATION_PROVIDER", "nitro")
    monkeypatch.setattr(attestation_server, "read_claims", lambda: {"email": EMAIL})
    monkeypatch.setattr(nitro_guest.NitroProvider, "detect", lambda: False)
    assert attestation_server.health().status_code == 503
    monkeypatch.setattr(nitro_guest.NitroProvider, "detect", lambda: True)
    assert attestation_server.health() == {"status": "ok"}
    monkeypatch.setattr(attestation_server, "read_claims", lambda: None)
    assert attestation_server.health().status_code == 503
