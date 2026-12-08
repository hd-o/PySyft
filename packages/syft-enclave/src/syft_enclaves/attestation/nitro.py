"""Appraise a fresh Nitro Sandbox report against an owner's local ECS policy."""

import base64
import json
import time
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any, Literal

import requests
import syft_crypto_python as syc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from pydantic import BaseModel, ConfigDict, Field, field_validator

from syft.sync.connections.s3.config import participant_handle
from syft.version import SYFT_VERSION
from syft_enclaves.attestation.claims import CLAIMS_VERSION, claims_digest
from syft_enclaves.attestation.envelope import (
    NITRO_FORMAT,
    AttestationEvidence,
    AttestationKind,
)
from syft_enclaves.attestation.result import AttestationError, AttestationResult
from syft_enclaves.optional_deps import require

# AWS publishes this root and its fingerprint in the Nitro Enclaves guide,
# "Verifying the root of trust". Only this commercial-partition root is trusted.
ROOT_CERT = Path(__file__).with_name("nitro_root_g1.pem")
REPORT_MAX_AGE_SECONDS = 300
CHALLENGE_BYTES = 32
NSM_RESPONSE_BYTES = 0x3000
MAX_HTTP_BYTES = 64 * 1024
SHA384_BYTES = 48
ECS_SERVICE = "ecs.amazonaws.com"


class NitroAppraisalPolicy(BaseModel):
    """The owner's independently derived task measurement and signer authority."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    runtime: Literal["ecs"] = "ecs"
    expected_guest_service: Literal["ecs.amazonaws.com"] = ECS_SERVICE
    expected_email: str
    expected_data_owners: tuple[str, ...] = Field(min_length=1)
    expected_pcr17: str = Field(pattern=r"^[0-9a-f]{96}$")
    kms_key_arn: str = Field(
        pattern=r"^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]{36}$"
    )

    _validate_email = field_validator("expected_email")(participant_handle)

    @field_validator("expected_data_owners")
    @classmethod
    def _ordered_owners(cls, owners: tuple[str, ...]) -> tuple[str, ...]:
        handles = sorted(participant_handle(owner) for owner in owners)
        if len(handles) != len(set(handles)):
            raise ValueError("Each Nitro approver must have a distinct handle")
        return tuple(handles)

    @field_validator("expected_pcr17")
    @classmethod
    def _nonzero_pcr(cls, pcr: str) -> str:
        if int(pcr, 16) == 0:
            raise ValueError("Nitro task policy measurement must be nonzero")
        return pcr

    @property
    def sha256(self) -> str:
        """Digest of every local policy field for the S3 enrollment."""
        return claims_digest(self.model_dump(mode="json"))


@dataclass
class NitroAttestationResult(AttestationResult):
    """Latest time a peer may use these attested keys."""

    expires_at: float = 0.0


def _cbor() -> Any:
    return require("cbor2", extra="nitro", feature="Nitro attestation")


def _decode_cbor(encoded: bytes) -> Any:
    if not isinstance(encoded, bytes) or len(encoded) > NSM_RESPONSE_BYTES:
        raise ValueError("Malformed Nitro CBOR input")
    stream = BytesIO(encoded)
    value = _cbor().load(stream, max_depth=12, allow_duplicate_keys=False)
    if stream.read(1):
        raise ValueError("Unexpected trailing Nitro CBOR bytes")
    return value


def _certificate_chain(document: dict) -> tuple[ec.EllipticCurvePublicKey, float]:
    crypto = require(
        "OpenSSL.crypto", extra="nitro", feature="Nitro certificate verification"
    )
    root = x509.load_pem_x509_certificate(ROOT_CERT.read_bytes())
    ca_der = document["cabundle"]
    if not isinstance(ca_der, list) or not 1 <= len(ca_der) <= 8:
        raise ValueError("Invalid Nitro certificate chain")
    expected_root = root.public_bytes(serialization.Encoding.DER)
    if ca_der[0] != expected_root:
        raise ValueError("Unexpected Nitro attestation root")
    leaf = x509.load_der_x509_certificate(document["certificate"])
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP384R1
    ):
        raise ValueError("Nitro attestation requires a P-384 signing certificate")
    if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("A CA certificate cannot sign a Nitro report")
    store = crypto.X509Store()
    store.add_cert(crypto.X509.from_cryptography(root))
    intermediates = [
        crypto.load_certificate(crypto.FILETYPE_ASN1, der) for der in ca_der[1:]
    ]
    context = crypto.X509StoreContext(
        store, crypto.X509.from_cryptography(leaf), intermediates
    )
    chain = context.get_verified_chain()
    return key, min(
        cert.to_cryptography().not_valid_after_utc.timestamp() for cert in chain
    )


def _verify_cose(encoded: bytes) -> tuple[dict, float]:
    cose = _decode_cbor(encoded)
    if isinstance(cose, _cbor().CBORTag):
        if cose.tag != 18:
            raise ValueError("Unexpected Nitro COSE tag")
        cose = cose.value
    protected, unprotected, payload, signature = cose
    if _decode_cbor(protected) != {1: -35} or unprotected != {}:
        raise ValueError("Nitro COSE must use protected ES384")
    if not isinstance(signature, bytes) or len(signature) != 2 * SHA384_BYTES:
        raise ValueError("Malformed Nitro COSE signature")
    document = _decode_cbor(payload)
    key, expires_at = _certificate_chain(document)
    der_signature = utils.encode_dss_signature(
        int.from_bytes(signature[:SHA384_BYTES], "big"),
        int.from_bytes(signature[SHA384_BYTES:], "big"),
    )
    message = _cbor().dumps(["Signature1", protected, b"", payload])
    key.verify(der_signature, message, ec.ECDSA(hashes.SHA384()))
    return document, expires_at


def _verify_report(
    document: dict, challenge: bytes, policy: NitroAppraisalPolicy
) -> float:
    if len(challenge) != CHALLENGE_BYTES or document["nonce"] != challenge:
        raise ValueError("Nitro challenge does not match")
    if document["digest"] != "SHA384" or not document["module_id"]:
        raise ValueError("Invalid Nitro module or digest")
    issued = document["timestamp"] / 1000
    now = time.time()
    if not 0 <= now - issued < REPORT_MAX_AGE_SECONDS:
        raise ValueError("Nitro report is stale or dated in the future")
    pcrs = document["pcrs"]
    for index in (0, 8, 17):
        measurement = pcrs.get(index)
        if (
            not isinstance(measurement, bytes)
            or len(measurement) != SHA384_BYTES
            or not any(measurement)
        ):
            raise ValueError(f"Missing or debug Nitro measurement PCR{index}")
    if pcrs[17].hex() != policy.expected_pcr17:
        raise ValueError("Nitro task policy PCR17 differs from enrollment")
    key = serialization.load_der_public_key(document["public_key"])
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Invalid Nitro KMS recipient RSA key")
    return issued + REPORT_MAX_AGE_SECONDS


def _verify_claims(document: dict, claims: dict, policy: NitroAppraisalPolicy) -> dict:
    if document["user_data"] != bytes.fromhex(claims_digest(claims)):
        raise ValueError("Nitro document does not commit to the published claims")
    if (
        claims["claims_version"] != CLAIMS_VERSION
        or claims["syft_version"] != SYFT_VERSION
    ):
        raise ValueError("Unexpected Nitro claims or Syft version")
    if claims["email"] != policy.expected_email or claims["data_owners"] != list(
        policy.expected_data_owners
    ):
        raise ValueError("Nitro enclave handle or approvers differ from enrollment")
    bundle = claims["key_bundle"]
    if (
        bundle["identity"] != policy.expected_email
        or bundle["id"] != f"did:syft:{policy.expected_email}"
    ):
        raise ValueError("Nitro key bundle belongs to another identity")
    syc.SyftPublicKeyBundle.from_did_document(bundle)
    return bundle


def _denies_other_measurements(statements: list, condition: str, expected: str) -> bool:
    for statement in statements:
        actions = statement.get("Action")
        if isinstance(actions, str):
            actions = [actions]
        denies_everyone = statement.get("Effect") == "Deny" and statement.get(
            "Principal"
        ) in ("*", {"AWS": "*"})
        applies_to_key = statement.get("Resource") == "*" and "kms:GenerateDataKey" in (
            actions or []
        )
        restriction = {"StringNotEqualsIgnoreCase": {condition: expected}}
        if (
            denies_everyone
            and applies_to_key
            and statement.get("Condition") == restriction
        ):
            return True
    return False


def _verify_guest_signer(
    encoded: bytes, policy: NitroAppraisalPolicy, kms_client: Any
) -> None:
    # An unconditional Allow or grant cannot supersede either of these Denies.
    # Only the owner may administer this verifier key or its policy.
    key_policy = kms_client.get_key_policy(
        KeyId=policy.kms_key_arn, PolicyName="default"
    )
    statements = json.loads(key_policy["Policy"])["Statement"]
    required = {
        "kms:RecipientAttestation:PCR8:ServiceName": policy.expected_guest_service,
        "kms:RecipientAttestation:PCR17": policy.expected_pcr17,
    }
    for condition, expected in required.items():
        if not _denies_other_measurements(statements, condition, expected):
            raise ValueError(
                f"Verifier KMS key policy must deny mismatched {condition}"
            )
    response = kms_client.generate_data_key(
        KeyId=policy.kms_key_arn,
        KeySpec="AES_256",
        Recipient={
            "KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256",
            "AttestationDocument": encoded,
        },
    )
    if (
        response.get("KeyId") != policy.kms_key_arn
        or not response.get("CiphertextForRecipient")
        or response.get("Plaintext")
    ):
        raise ValueError("KMS did not confirm the ECS signer for this recipient")


def verify_nitro_evidence(
    evidence: AttestationEvidence,
    *,
    policy: NitroAppraisalPolicy,
    challenge: bytes,
    kms_client: Any,
) -> NitroAttestationResult:
    """Verify a challenged report locally and confirm its signer with the owner's KMS key."""
    try:
        if (
            evidence.kind != AttestationKind.NITRO
            or evidence.format != NITRO_FORMAT
            or evidence.schema_version != 1
        ):
            raise ValueError("Expected a Nitro attestation envelope")
        encoded = base64.b64decode(evidence.body, validate=True)
        document, certificate_expiry = _verify_cose(encoded)
        expiry = min(_verify_report(document, challenge, policy), certificate_expiry)
        bundle = _verify_claims(document, evidence.metadata["claims"], policy)
        _verify_guest_signer(encoded, policy, kms_client)
        if time.time() >= expiry:
            raise ValueError("Nitro attestation expired during verification")
    except Exception as error:
        raise AttestationError(f"Nitro attestation failed: {error}") from error
    result = NitroAttestationResult(verified_key_bundle=bundle, expires_at=expiry)
    result.add(
        "nitro",
        "AWS Nitro Sandbox",
        True,
        "Verified task, signer, challenge, approvers and keys",
    )
    return result


def fetch_nitro_evidence(endpoint: str, challenge: bytes) -> AttestationEvidence:
    """Fetch the challenge response, bounding the untrusted response before decoding."""
    with requests.get(
        f"{endpoint.rstrip('/')}/attestation",
        params={"nonce": challenge.hex()},
        timeout=10,
        allow_redirects=False,
        stream=True,
    ) as response:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_content(chunk_size=8192):
            body.extend(chunk)
            if len(body) > MAX_HTTP_BYTES:
                raise AttestationError("Oversized Nitro attestation response")
    return AttestationEvidence.model_validate(json.loads(body)["evidence"])
