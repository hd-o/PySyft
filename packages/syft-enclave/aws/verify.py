"""Challenge the guest using the participant's reviewed task and AWS profile."""

import argparse
import json
import secrets
from pathlib import Path

import boto3
from policy import generate_policy

from syft_enclaves.attestation.nitro import (
    NitroAppraisalPolicy,
    fetch_nitro_evidence,
    verify_nitro_evidence,
)


def main() -> None:
    """Verify one fresh guest report and print the participant's policy digest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", type=Path)
    parser.add_argument("endpoint")
    parser.add_argument("kms_key_arn")
    parser.add_argument(
        "--kms-profile", help="Verifier AWS profile in the key’s account"
    )
    args = parser.parse_args()
    task = json.loads(args.task.read_text())
    (container,) = task["containerDefinitions"]
    environment = {item["name"]: item["value"] for item in container["environment"]}
    policy = NitroAppraisalPolicy(
        expected_email=environment["SYFT_ENCLAVE_EMAIL"],
        expected_data_owners=tuple(environment["SYFT_ENCLAVE_DATA_OWNERS"].split(",")),
        expected_pcr17=generate_policy(args.task)["pcr17"],
        kms_key_arn=args.kms_key_arn,
    )
    challenge = secrets.token_bytes(32)
    report = fetch_nitro_evidence(args.endpoint, challenge)
    result = verify_nitro_evidence(
        report,
        policy=policy,
        challenge=challenge,
        kms_client=boto3.Session(profile_name=args.kms_profile).client(
            "kms", region_name=policy.kms_key_arn.split(":")[3]
        ),
    )
    print(
        json.dumps(
            {
                "enclave": policy.expected_email,
                "policy_sha256": policy.sha256,
                "expires_at": result.expires_at,
                "verified_public_bundle": result.verified_key_bundle,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
