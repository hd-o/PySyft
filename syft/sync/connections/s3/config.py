"""Local enrollment for an S3 collaboration."""

import hashlib
import re
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from syft.sync.connections.base_connection import ConnectionConfig
from syft.sync.peers.peer_store import PeerStore

Participant = str | dict[str, str]
ROLE_ARN = re.compile(r"^arn:([\w-]+):iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_/-]+)$")
HANDLE = re.compile(r"[a-z0-9_.+-]+@[a-z0-9.-]+", re.ASCII)


def participant_handle(handle: str) -> str:
    """Normalize a participant handle for use in the local datasite and S3 paths."""
    email = handle.lower()
    if not HANDLE.fullmatch(email):
        raise ValueError(f"Invalid participant email: {handle!r}")
    return email


class GoogleBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    provider: Literal["gcp"]

    _validate_id = field_validator("id")(participant_handle)


class AWSBinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    provider: Literal["aws"]
    role_arn: str = Field(pattern=ROLE_ARN.pattern)

    _validate_id = field_validator("id")(participant_handle)


class AWSMember(AWSBinding):
    role_id: str = Field(min_length=1, pattern="^[a-zA-Z0-9]+$")
    key_fingerprint: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
    nitro_policy_sha256: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _require_key_or_nitro_policy(self) -> Self:
        if bool(self.key_fingerprint) == bool(self.nitro_policy_sha256):
            raise ValueError("Enroll exactly one Syft key or Nitro appraisal policy")
        return self

    def verify_caller(self, caller: dict) -> None:
        """Match an STS assumed-role session to its provisioned IAM identity."""
        partition, account, role_path = ROLE_ARN.fullmatch(self.role_arn).groups()
        role_name = role_path.rsplit("/", 1)[-1]
        assumed_role = f"arn:{partition}:sts::{account}:assumed-role/{role_name}/"
        user_id, separator, session_name = caller["UserId"].partition(":")
        role_matches = caller["Arn"] == assumed_role + session_name
        account_matches = caller["Account"] == account
        id_matches = separator and session_name and user_id == self.role_id
        if not (role_matches and account_matches and id_matches):
            raise ValueError(
                f"AWS credentials do not identify the enrolled role for {self.id}"
            )


class S3Roster(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1]
    members: list[AWSMember | GoogleBinding]

    @model_validator(mode="after")
    def _unique_bindings(self) -> Self:
        bindings = [(member.id, member.provider) for member in self.members]
        aws_members = [
            member for member in self.members if isinstance(member, AWSMember)
        ]
        fingerprints = [m.key_fingerprint for m in aws_members if m.key_fingerprint]
        if len(fingerprints) != len(set(fingerprints)):
            raise ValueError("Each AWS participant must have its own identity key")
        aws_roles = [member.role_arn for member in aws_members]
        if len(set(bindings)) != len(bindings) or len(set(aws_roles)) != len(aws_roles):
            raise ValueError(
                "Each AWS role and participant/provider binding must be unique"
            )
        return self

    @property
    def aws_members(self) -> dict[str, AWSMember]:
        return {
            member.id: member
            for member in self.members
            if isinstance(member, AWSMember)
        }

    def resolve(self, participant: Participant) -> AWSMember:
        if isinstance(participant, str):
            handle = participant_handle(participant)
            if sum(member.id == handle for member in self.members) > 1:
                raise ValueError(f"Select an explicit provider binding for {handle}")
        else:
            binding = AWSBinding.model_validate(participant)
            handle = binding.id
            member = self.aws_members.get(handle)
            if member is None or binding.role_arn != member.role_arn:
                raise ValueError(f"AWS binding does not match enrollment for {handle}")
        if handle not in self.aws_members:
            raise ValueError(f"No trusted AWS enrollment for {handle}")
        return self.aws_members[handle]


class S3ConnectionConfig(ConnectionConfig):
    """S3 collaboration and local trusted roster. Profile selects an SDK credential chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
    region: str = Field(min_length=1)
    roster_path: Path
    profile: str | None = None

    @field_validator("roster_path")
    @classmethod
    def _absolute_roster_path(cls, path: Path) -> Path:
        return path.expanduser().resolve()

    def load_roster(self) -> S3Roster:
        return S3Roster.model_validate_json(self.roster_path.read_bytes())


def prepare_s3_identity(email: str, key_file: str | Path) -> str:
    """Load or create your local Syft keys and return the enrollment fingerprint."""
    store = PeerStore.create(email=participant_handle(email), keys_path=key_file)
    return hashlib.sha256(bytes(store.public_key.identity_key_bytes)).hexdigest()
