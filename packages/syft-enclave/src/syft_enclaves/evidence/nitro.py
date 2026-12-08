"""Request challenge-bound evidence directly from the guest's Nitro Security Module."""

import base64
import ctypes
import os
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from syft_enclaves.attestation.claims import claims_digest
from syft_enclaves.attestation.envelope import (
    NITRO_FORMAT,
    AttestationEvidence,
    AttestationKind,
)
from syft_enclaves.attestation.nitro import CHALLENGE_BYTES, NSM_RESPONSE_BYTES
from syft_enclaves.optional_deps import require

NSM_DEVICE = Path("/dev/nsm")
# Linux uapi/linux/nsm.h: _IOWR(0x0A, 0, struct nsm_raw), four __u64 fields.
NSM_IOCTL_RAW = 0xC0200A00


@lru_cache(maxsize=1)
def _boot_public_key() -> bytes:
    """KMS encrypts its signer-check response to this guest-generated RSA key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _request_document(challenge: bytes, user_data: bytes) -> bytes:
    cbor = require("cbor2", extra="nitro", feature="Nitro evidence collection")
    # The Linux-only interface is imported on the guest, never on owner clients.
    import fcntl

    request = cbor.dumps(
        {
            "Attestation": {
                "nonce": challenge,
                "user_data": user_data,
                "public_key": _boot_public_key(),
            }
        }
    )
    request_buffer = ctypes.create_string_buffer(request)
    response_buffer = ctypes.create_string_buffer(NSM_RESPONSE_BYTES)
    iov = struct.Struct("=QQQQ")
    message = bytearray(
        iov.pack(
            ctypes.addressof(request_buffer),
            len(request),
            ctypes.addressof(response_buffer),
            len(response_buffer),
        )
    )
    with NSM_DEVICE.open("rb", buffering=0) as device:
        fcntl.ioctl(device.fileno(), NSM_IOCTL_RAW, message, True)
    size = iov.unpack(message)[3]
    if not 0 < size <= NSM_RESPONSE_BYTES:
        raise RuntimeError("Invalid Nitro Security Module response length")
    response = cbor.loads(response_buffer.raw[:size])
    if "Attestation" not in response:
        raise RuntimeError("Nitro Security Module declined the attestation request")
    return response["Attestation"]["document"]


class NitroProvider:
    """Collect COSE evidence that commits only to the runner's own claims."""

    kind = AttestationKind.NITRO
    probe_path = NSM_DEVICE
    binds_claims = True

    @classmethod
    def detect(cls) -> bool:
        return cls.probe_path.is_char_device()

    @classmethod
    def from_settings(cls, settings: Any) -> "NitroProvider":
        return cls()

    def collect(
        self, claims: dict | None = None, *, challenge: bytes | None = None
    ) -> AttestationEvidence:
        """Mint evidence, using a fresh boot nonce for the version-file announcement."""
        if not claims or not claims.get("key_bundle"):
            raise ValueError(
                "Nitro attestation requires the guest's initialized key bundle"
            )
        if challenge is None:
            challenge = os.urandom(CHALLENGE_BYTES)
        if len(challenge) != CHALLENGE_BYTES:
            raise ValueError("Nitro attestation requires a 32-byte challenge")
        document = _request_document(challenge, bytes.fromhex(claims_digest(claims)))
        return AttestationEvidence(
            kind=self.kind,
            format=NITRO_FORMAT,
            body=base64.b64encode(document).decode("ascii"),
            metadata={"claims": claims},
        )

    def describe(self, evidence: AttestationEvidence) -> dict[str, str]:
        return {"format": evidence.format}
