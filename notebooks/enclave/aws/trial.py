"""Provision and configure the single-machine AWS notebook walkthrough."""

import argparse
from contextlib import contextmanager
from ipaddress import ip_network
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import tempfile
from typing import Iterator

from syft_rds import prepare_s3_identity

REPO = Path(__file__).resolve().parents[3]
MODULE = REPO / "packages/syft-enclave/aws"
DEMO = Path.home() / ".syft/aws-nitro-demo"
TRIAL = DEMO / "trial"
CONFIG = TRIAL / "aws-config"
MANIFEST = TRIAL / "operator.json"
TFVARS = TRIAL / "trial.tfvars.json"
TASK = TRIAL / "task.json"
REGION = "us-east-1"
LOGIN_PROFILE = "syft-nitro-login"
OPERATOR_PROFILE = "syft-nitro-operator"
GUEST = "enclave@example.org"
OWNER = "alice@example.org"
PARTICIPANTS = {"owner": OWNER, "researcher": "researcher@example.org"}


def _run(*args: str, env: dict[str, str] | None = None) -> str:
    """Capture command output for later steps and propagate command failures."""
    return subprocess.check_output(args, env=env, text=True).strip()


def _aws(*args: str, profile: str = OPERATOR_PROFILE) -> str:
    """Pin the CLI profile and region so AWS calls use the trial's settings."""
    return _run("aws", "--region", REGION, "--profile", profile, *args)


def _write_json(path: Path, value: dict) -> None:
    """Publish JSON atomically so readers never see a partially written file."""
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        json.dump(value, file, indent=2)
        file.write("\n")

    Path(file.name).replace(path)


def _configure_local_profiles(manifest: dict, roles: dict | None = None) -> None:
    """Write isolated profiles so Terraform and both notebooks reuse one login."""
    source = [
        "env",
        f"AWS_CONFIG_FILE={manifest['login_config']}",
        f"AWS_SHARED_CREDENTIALS_FILE={manifest['login_credentials']}",
        "aws",
        "configure",
        "export-credentials",
        "--profile",
        LOGIN_PROFILE,
        "--format",
        "process",
    ]

    profiles = [
        f"[profile {OPERATOR_PROFILE}]\ncredential_process = {shlex.join(source)}\nregion = {REGION}\n"
    ]

    if roles:
        for participant, email in PARTICIPANTS.items():
            profiles.append(
                f"[profile syft-nitro-{participant}]\n"
                f"source_profile = {OPERATOR_PROFILE}\n"
                f"role_arn = {roles[email]['role_arn']}\n"
                f"region = {REGION}\n"
            )

    CONFIG.write_text("\n".join(profiles))

    os.environ.update(
        AWS_CONFIG_FILE=str(CONFIG),
        AWS_SHARED_CREDENTIALS_FILE=str(TRIAL / "aws-credentials"),
        AWS_PROFILE=OPERATOR_PROFILE,
        AWS_REGION=REGION,
        AWS_PAGER="",
    )


def _operator(profile: str = OPERATOR_PROFILE) -> tuple[str, str]:
    """Resolve the CLI login to a stable IAM principal for role trust and cleanup."""
    identity = json.loads(
        _aws("sts", "get-caller-identity", "--output", "json", profile=profile)
    )

    arn = identity["Arn"]

    if ":assumed-role/" in arn:
        name = arn.split("/")[1]

        arn = _aws(
            "iam",
            "get-role",
            "--role-name",
            name,
            "--query",
            "Role.Arn",
            "--output",
            "text",
            profile=profile,
        )

    if not arn.startswith(
        (
            f"arn:aws:iam::{identity['Account']}:user/",
            f"arn:aws:iam::{identity['Account']}:role/",
        )
    ):
        raise ValueError("Sign in as an IAM user or role with deployment permissions.")

    return identity["Account"], arn


def _default_network() -> dict:
    """Select public subnets and a free CIDR so the trial guest can run privately."""
    vpc = _aws(
        "ec2",
        "describe-vpcs",
        "--filters",
        "Name=is-default,Values=true",
        "--query",
        "Vpcs[0].VpcId",
        "--output",
        "text",
    )

    if vpc == "None":
        raise ValueError("No default VPC in us-east-1. See the README's network setup.")

    subnets = json.loads(
        _aws(
            "ec2",
            "describe-subnets",
            "--filters",
            f"Name=vpc-id,Values={vpc}",
            "--query",
            "Subnets",
            "--output",
            "json",
        )
    )

    zones = set(
        _aws(
            "ec2",
            "describe-instance-type-offerings",
            "--location-type",
            "availability-zone",
            "--filters",
            "Name=instance-type,Values=m7i.2xlarge",
            "--query",
            "InstanceTypeOfferings[].Location",
            "--output",
            "text",
        ).split()
    )

    defaults = {
        subnet["AvailabilityZone"]: subnet["SubnetId"]
        for subnet in subnets
        if subnet["DefaultForAz"] and subnet["State"] == "available"
    }

    primary = sorted(defaults.keys() & zones)

    if not primary or len(defaults) < 2:
        raise ValueError(
            "The default VPC needs public default subnets in two zones, including one with m7i.2xlarge."
        )

    secondary = sorted(defaults.keys() - {primary[0]})[0]

    vpc_cidr = _aws(
        "ec2",
        "describe-vpcs",
        "--vpc-ids",
        vpc,
        "--query",
        "Vpcs[0].CidrBlock",
        "--output",
        "text",
    )

    used = [ip_network(subnet["CidrBlock"]) for subnet in subnets]

    for candidate in ip_network(vpc_cidr).subnets(new_prefix=24):
        if all(not candidate.overlaps(network) for network in used):
            return {
                "vpc_id": vpc,
                "public_subnets": [defaults[primary[0]], defaults[secondary]],
                "private_cidr": str(candidate),
            }

    raise ValueError(
        "The default VPC has no available /24 for the private task subnet."
    )


@contextmanager
def _registry_auth(registry: str, profile: str) -> Iterator[dict[str, str]]:
    """Set temporary ECR auth so the policy generator can read the private image."""
    config_path = Path.home() / ".docker/config.json"
    config_path.parent.mkdir(mode=0o700, exist_ok=True)
    config = json.loads(config_path.read_text()) if config_path.exists() else {}
    auths = config.setdefault("auths", {})
    previous = auths.get(registry)

    token = _aws(
        "ecr",
        "get-authorization-token",
        "--query",
        "authorizationData[0].authorizationToken",
        "--output",
        "text",
        profile=profile,
    )

    entry = {"auth": token}
    auths[registry] = entry
    _write_json(config_path, config)

    try:
        yield entry
    finally:
        current = json.loads(config_path.read_text())

        if current.get("auths", {}).get(registry) == entry:
            if previous is None:
                del current["auths"][registry]
            else:
                current["auths"][registry] = previous

            _write_json(config_path, current)


def _build_image(repository: str, auth: dict[str, str]) -> None:
    """Build and push an amd64 image so the ECS task can pin its ECR digest."""
    registry = repository.split("/")[0]

    active_dir = Path(
        os.getenv("DOCKER_CONFIG", str(Path.home() / ".docker"))
    ).resolve()

    active_config = active_dir / "config.json"
    config = json.loads(active_config.read_text()) if active_config.exists() else {}
    config.setdefault("auths", {})[registry] = auth
    config.setdefault("credHelpers", {})[registry] = ""

    with tempfile.TemporaryDirectory() as directory:
        docker_dir = Path(directory)

        for name in ("contexts", "buildx", "cli-plugins"):
            source = active_dir / name

            if source.is_dir():
                (docker_dir / name).symlink_to(source, target_is_directory=True)

        _write_json(docker_dir / "config.json", config)

        subprocess.run(
            [
                "docker",
                "--config",
                str(docker_dir),
                "buildx",
                "build",
                "--platform",
                "linux/amd64",
                "--provenance=false",
                "--sbom=false",
                "-f",
                str(MODULE / "Dockerfile"),
                "-t",
                f"{repository}:trial",
                "--push",
                str(REPO),
            ],
            check=True,
        )


def _terraform(module: str, action: str, *args: str) -> str:
    """Run Terraform with trial state isolated from other deployments."""
    directory = MODULE / "registry" if module == "registry" else MODULE

    env = {
        **os.environ,
        "TF_DATA_DIR": str(TRIAL / f"{module}-plugins"),
        "TF_WORKSPACE": "default",
    }

    state = f"-state={TRIAL / (module + '.tfstate')}"
    command = ["terraform", f"-chdir={directory}", action]

    if action == "init":
        command.extend(("-input=false", "-lockfile=readonly"))
    else:
        command.append(state)

    if action == "output":
        return _run(*command, *args, env=env)

    subprocess.run([*command, *args], env=env, check=True)
    return ""


def _participants() -> dict:
    """Prepare the notebooks' local keys and return fingerprints for the roster."""
    fingerprints = {}

    for participant, email in PARTICIPANTS.items():
        directory = DEMO / participant
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        fingerprints[email] = prepare_s3_identity(email, directory / "identity.json")

    return fingerprints


def _check_deploy_tools() -> None:
    """Check local tools before creating trial state or billable resources."""
    commands = ("terraform", "docker", "ecs-nitro-sandbox-genpolicy")
    missing_commands = [command for command in commands if not shutil.which(command)]

    if missing_commands:
        raise SystemExit(
            f"Missing commands on PATH: {', '.join(missing_commands)}. "
            "See step 2 in notebooks/enclave/aws/README.md."
        )

    try:
        builder = _run("docker", "buildx", "inspect", "--bootstrap")
    except subprocess.CalledProcessError as error:
        raise SystemExit(
            "Docker Buildx could not start the selected builder. "
            "See step 2 in notebooks/enclave/aws/README.md."
        ) from error

    builder_lines = builder.splitlines()
    platform_lines = [
        line for line in builder_lines if line.lstrip().startswith("Platforms:")
    ]
    if any("linux/amd64" in line for line in platform_lines):
        return

    # Buildx can print node errors and still exit successfully.
    builder_errors = [
        line.strip() for line in builder_lines if line.lstrip().startswith("Error:")
    ]
    if builder_errors:
        raise SystemExit(
            "\n".join(["Docker Buildx could not inspect its builder.", *builder_errors])
            + "\nSee the machine setup in notebooks/enclave/aws/README.md."
        )

    raise SystemExit("Select a Docker Buildx builder that supports linux/amd64.")


def _deploy() -> None:
    """Provision the trial resources and export the task for manual review."""
    if TRIAL.exists():
        raise ValueError(
            f"A trial already has local state at {TRIAL}. Run destroy before starting again."
        )

    _check_deploy_tools()
    account, principal = _operator(LOGIN_PROFILE)
    name = f"syft-nitro-{secrets.token_hex(4)}"

    manifest = {
        "name": name,
        "account": account,
        "principal": principal,
        "login_config": str(
            Path(os.getenv("AWS_CONFIG_FILE", "~/.aws/config")).expanduser().resolve()
        ),
        "login_credentials": str(
            Path(os.getenv("AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"))
            .expanduser()
            .resolve()
        ),
    }

    TRIAL.mkdir(mode=0o700, parents=True)
    _write_json(MANIFEST, manifest)
    _configure_local_profiles(manifest)
    subprocess.run(["bash", str(MODULE / "preflight.sh")], check=True)
    network = _default_network()

    verifier_ip = _run(
        "curl", "-4fsS", "--max-time", "10", "https://checkip.amazonaws.com"
    )

    verifier_cidr = str(ip_network(f"{verifier_ip}/32"))
    fingerprints = _participants()
    bucket = f"{name}-{account}"
    _terraform("registry", "init")

    _terraform(
        "registry", "apply", f"-var=repository_name={name}", "-var=disposable=true"
    )

    repository = _terraform("registry", "output", "-raw", "repository_url")
    registry = repository.split("/")[0]

    with _registry_auth(registry, OPERATOR_PROFILE) as auth:
        _build_image(repository, auth)

        digest = _aws(
            "ecr",
            "describe-images",
            "--repository-name",
            name,
            "--image-ids",
            "imageTag=trial",
            "--query",
            "imageDetails[0].imageDigest",
            "--output",
            "text",
        )

        _write_json(
            TFVARS,
            {
                **network,
                "region": REGION,
                "name": name,
                "bucket_name": bucket,
                "verifier_cidrs": [verifier_cidr],
                "image": f"{repository}@{digest}",
                "enclave_email": GUEST,
                "data_owners": [OWNER],
                "disposable": True,
                "participants": {
                    email: {"principal_arn": principal, "key_fingerprint": fingerprint}
                    for email, fingerprint in fingerprints.items()
                },
            },
        )

        _terraform("runtime", "init")
        _terraform("runtime", "apply", f"-var-file={TFVARS}")

    TASK.write_text(_terraform("runtime", "output", "-json", "task_definition") + "\n")
    roles = json.loads(_terraform("runtime", "output", "-json", "roles"))
    _write_json(TRIAL / "roles.json", roles)
    _configure_local_profiles(manifest, roles)

    print(
        f"Review {TASK} against {TFVARS} and {TRIAL / 'roles.json'} before configure."
    )


def _configure(manifest: dict) -> None:
    """Measure the reviewed task and set up KMS keys so both notebooks can attest."""
    roles = json.loads((TRIAL / "roles.json").read_text())
    trial = json.loads(TFVARS.read_text())
    endpoint = _terraform("runtime", "output", "-raw", "endpoint")
    print(_run("curl", "-fsS", "--max-time", "20", f"{endpoint}/health"))

    for participant, email in PARTICIPANTS.items():
        profile = f"syft-nitro-{participant}"
        role = roles[email]

        identity = _aws(
            "sts",
            "get-caller-identity",
            "--query",
            "UserId",
            "--output",
            "text",
            profile=profile,
        )

        if identity.partition(":")[0] != role["role_id"]:
            raise ValueError(f"{profile} did not assume the enrolled IAM role.")

        env = {
            **os.environ,
            "XDG_CACHE_HOME": str(TRIAL / f"{participant}-policy-cache"),
        }

        with _registry_auth(trial["image"].split("/")[0], profile):
            pcr17 = _run(
                "python3", str(MODULE / "policy.py"), "--task", str(TASK), env=env
            )

        stack = f"{manifest['name']}-{participant}"

        print(
            _aws(
                "cloudformation",
                "deploy",
                "--stack-name",
                stack,
                "--no-fail-on-empty-changeset",
                "--template-file",
                str(MODULE / "verifier-key.yaml"),
                "--parameter-overrides",
                f"OwnerRoleArn={role['role_arn']}",
                f"KeyAdministratorArn={manifest['principal']}",
                f"PolicyPcr17={pcr17}",
            )
        )

        key_arn = _aws(
            "cloudformation",
            "describe-stacks",
            "--stack-name",
            stack,
            "--query",
            "Stacks[0].Outputs[?OutputKey=='KeyArn'].OutputValue | [0]",
            "--output",
            "text",
        )

        _write_json(
            TRIAL / f"{participant}.json",
            {
                "endpoint": endpoint,
                "profile": profile,
                "pcr17": pcr17,
                "kms_key_arn": key_arn,
            },
        )

        print(f"Configured {profile} with its own KMS verifier key.")


def _destroy(manifest: dict) -> None:
    """Remove the trial's AWS resources to stop charges and archive local state."""
    name = manifest["name"]

    active = set(
        _aws(
            "cloudformation",
            "list-stacks",
            "--query",
            "StackSummaries[?StackStatus!='DELETE_COMPLETE'].StackName",
            "--output",
            "text",
        ).split()
    )

    for participant in PARTICIPANTS:
        stack = f"{name}-{participant}"

        if stack in active:
            _aws("cloudformation", "delete-stack", "--stack-name", stack)

            _aws(
                "cloudformation", "wait", "stack-delete-complete", "--stack-name", stack
            )

    if (TRIAL / "runtime.tfstate").exists():
        trial = json.loads(TFVARS.read_text())

        with _registry_auth(trial["image"].split("/")[0], OPERATOR_PROFILE):
            _terraform("runtime", "destroy", f"-var-file={TFVARS}")

    if (TRIAL / "registry.tfstate").exists():
        _terraform(
            "registry",
            "destroy",
            f"-var=repository_name={name}",
            "-var=disposable=true",
        )

    archive = TRIAL.with_name(name)
    TRIAL.rename(archive)
    print(f"Removed trial resources. Local records are in {archive}.")


def main() -> None:
    """Run the requested step with the named login to target the intended account."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["deploy", "configure", "destroy"])
    args = parser.parse_args()

    for setting in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        os.environ.pop(setting, None)

    os.environ["AWS_PAGER"] = ""
    os.environ["PATH"] = f"{DEMO / 'bin'}{os.pathsep}{os.environ['PATH']}"

    if args.action == "deploy":
        _deploy()
        return

    manifest = json.loads(MANIFEST.read_text())

    roles = (
        json.loads((TRIAL / "roles.json").read_text())
        if args.action == "configure"
        else None
    )

    _configure_local_profiles(manifest, roles)
    account, principal = _operator()

    if (account, principal) != (manifest["account"], manifest["principal"]):
        raise ValueError(
            "Sign in with the same AWS account and IAM principal used to deploy."
        )

    if args.action == "configure":
        _configure(manifest)
    else:
        _destroy(manifest)


if __name__ == "__main__":
    main()
