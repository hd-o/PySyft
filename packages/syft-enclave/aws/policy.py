"""Derive a task's policy using the AWS-signed reference policy generator."""

import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GENERATOR = "ecs-nitro-sandbox-genpolicy"
GENERATOR_SHA256 = {
    "aarch64": "2d0c7d2a993d0e76b9d583343ed153511a8f5c23b2df4f773c5ba9c4a302a118",
    "x86_64": "75f2f7878f052edc218823d29de73d753e0a1c5ad8e200fed140f3be1c09be1e",
}


def generate_policy(task: Path) -> dict[str, str]:
    """Compute the policy envelope and PCR17 from the exact local task inputs."""
    executable = shutil.which(GENERATOR)
    if not executable:
        raise RuntimeError(f"Install {GENERATOR} 0.1.4274.0 and add it to PATH")
    with Path(executable).open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    if digest != GENERATOR_SHA256.get(platform.machine()):
        raise ValueError("Unexpected policy generator binary for this platform")
    command = [executable, "--task-definition", str(task), "--output"]
    envelope = subprocess.check_output([*command, "envelope"], text=True).strip()
    measurements = subprocess.check_output([*command, "pcrs"], text=True)
    condition = json.loads(measurements[measurements.index("{") :])[
        "StringEqualsIgnoreCase"
    ]
    pcr17 = condition["kms:RecipientAttestation:PCR17"]
    if condition[
        "kms:RecipientAttestation:PCR8:ServiceName"
    ] != "ecs.amazonaws.com" or not re.fullmatch("[0-9a-f]{96}", pcr17):
        raise ValueError("The generator did not return the expected ECS measurements")
    return {"envelope": envelope, "pcr17": pcr17}


def main() -> None:
    """Read a local task or Terraform external-data query and emit its policy."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--task", type=Path, help="Independent owner's pinned task JSON"
    )
    args = parser.parse_args()
    if args.task:
        print(generate_policy(args.task)["pcr17"])
        return
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "task.json"
        path.write_text(json.load(sys.stdin)["task"])
        print(json.dumps(generate_policy(path)))


if __name__ == "__main__":
    main()
