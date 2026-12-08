"""Verify real COSE signatures on synthetic documents, without AWS hardware."""

import base64
import json
import os
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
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
