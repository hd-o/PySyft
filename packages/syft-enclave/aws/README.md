# Trial an AWS Nitro Sandbox with PySyft

Deploy a Nitro guest on ECS in `us-east-1`. Two data owners and one
researcher verify the guest and use S3 to run a job that requires both
owners' approval.

## Prepare the trial

- Use a paid-plan AWS account with eight available Standard On-Demand
  vCPUs for an `m7i.2xlarge` in `us-east-1`. Sign in as a principal that can
  provision the trial's ECS, EC2, ECR, CloudFormation, IAM, and S3 resources
  and query regional quotas.
- Provide two public subnets in distinct availability zones in one VPC.
  The first subnet must be in a zone offering `m7i.2xlarge`. Choose an
  unused private subnet CIDR and collect each verifier's public IPv4 CIDR.
- Use Linux x86-64 or arm64 with Python 3.12, uv, just, AWS CLI v2, curl,
  OpenSSL, and Docker. The operator also needs Terraform 1.5 or later and
  Buildx capable of building `linux/amd64`.

Start at the checkout root on the operator's and each participant's machine.

```sh
# Install the locked Nitro dependencies so the participant client can attest.
uv sync --locked --package syft-enclave --extra nitro

# Enter the enclave package to run its Just recipes.
cd packages/syft-enclave

# Install the pinned ECS policy generator to reproduce the task measurement.
just nitro-install-policy-tool "$HOME/.local/bin"

# Add the install directory to PATH so the verification commands find the tool.
export PATH="$HOME/.local/bin:$PATH"

# Set the AWS CLI region to match the trial deployment.
export AWS_REGION=us-east-1
```

Each participant generates a local identity using Python from the installed
uv environment. Send the operator the fingerprint, email, and source IAM
principal ARN over an authenticated channel. Keep the key file private.

```python
from syft_rds import prepare_s3_identity

print(prepare_s3_identity("alice@example.org", "alice.key.json"))
```

## Build and deploy

As the operator, set `REPO` to a dedicated ECR repository name and run from
`packages/syft-enclave`. The ECR login must put the registry's credentials
in the `auths` entry of `~/.docker/config.json` for the policy generator.

```sh
# Check AWS plan, quota, and instance offerings before creating resources.
just nitro-preflight

# Create a private ECR repository to store the trial image.
just nitro-create-registry "$REPO" true

# Read the repository URL to use for Docker login and the image tag.
uri=$(terraform -chdir=aws/registry output -raw repository_url)

# Authenticate Docker to ECR so it can push the private image.
aws ecr get-login-password | docker login --username AWS --password-stdin \
  "${uri%%/*}"

# Build and push a single-platform image for the x86-64 ECS host.
docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
  -f aws/Dockerfile -t "$uri:trial" --push ../..

# Read the pushed image's digest so the task can pin that exact image.
digest=$(aws ecr describe-images --repository-name "$REPO" \
  --image-ids imageTag=trial --query 'imageDetails[0].imageDigest' \
  --output text)

# Print the digest-pinned image reference to copy into trial.tfvars.
echo "$uri@$digest"
```

Fill in a local `trial.tfvars` with the printed image reference, network
values, and participant details. List each distinct verifier CIDR once.
Keep this file and both Terraform states for teardown.

```hcl
name           = "syft-nitro-trial"
region         = "us-east-1"
bucket_name    = "<globally unique disposable bucket>"
vpc_id         = "<existing VPC>"
public_subnets = ["<public subnet A>", "<public subnet B>"]
private_cidr   = "<unused subnet CIDR inside that VPC>"
verifier_cidrs = ["<Alice IP>/32", "<Bob IP>/32", "<researcher IP>/32"]
image          = "<private ECR URI>@sha256:<64 hex characters>"
enclave_email  = "enclave@example.org"
data_owners    = ["alice@example.org", "bob@example.org"]
participants = {
  "alice@example.org" = {
    principal_arn   = "<Alice's source IAM principal ARN>"
    key_fingerprint = "<Alice's fingerprint>"
  }
  "bob@example.org" = {
    principal_arn   = "<Bob's source IAM principal ARN>"
    key_fingerprint = "<Bob's fingerprint>"
  }
  "researcher@example.org" = {
    principal_arn   = "<researcher's source IAM principal ARN>"
    key_fingerprint = "<researcher's fingerprint>"
  }
}
disposable = true
```

```sh
# Provision the ECS task and S3 resources from the trial configuration.
just nitro-deploy /absolute/path/trial.tfvars

# Save the deployed task definition for independent review and measurement.
just nitro-task > task.json

# Read the IAM role ARNs and IDs for participant profiles and rosters.
terraform -chdir=aws output -json roles

# Read the guest endpoint for health checks and attestation.
terraform -chdir=aws output -raw endpoint
```

Give each participant `task.json`, the role ARNs and IDs, and the guest
endpoint. Wait for the endpoint's `/health` check to pass before attesting.

## Independently verify and enroll the guest

On each participant's machine, configure `MEMBER_PROFILE` to assume that
participant's deployed role. Repeat the ECR login above with this profile
and the registry from the pinned image. [S3 profile setup][s3-enrollment]

Review `task.json` against the agreed image, bucket, guest email, owners,
IAM roles, and human key fingerprints. Check that it runs one container
as `0:0` with `/bin/bash /app/start.sh` in `/app` and the offline installer
settings `UV_OFFLINE`, `UV_NO_INDEX`, `UV_NO_BUILD`, and `/opt/syft/wheels`.

```sh
# Generate the ECS admission policy from the reviewed task for inspection.
ecs-nitro-sandbox-genpolicy --task-definition task.json --output policy

# Print the expected PCR17 to use when verifying the guest's attestation.
just nitro-policy task.json
```

Check the generated policy against the reviewed task and save PCR17.
Create a separate CloudFormation stack (`STACK`) per participant in that
participant's trusted AWS account. Set `OWNER_ADMIN` to the AWS profile
that deploys the stack, `ADMIN_ARN` to the key administrator's IAM ARN,
and `VERIFIER_ROLE` to the IAM role ARN used by `VERIFIER_PROFILE`. Both
key principals must belong to the key's account. Set `KEY_ARN` to the
stack's printed key ARN and `ENDPOINT` to the deployed guest endpoint.

```sh
# Create a KMS verifier key tied to PCR17 in the participant's trusted account.
AWS_PROFILE="$OWNER_ADMIN" just nitro-create-verifier \
  "$STACK" "$VERIFIER_ROLE" "$ADMIN_ARN" task.json

# Verify a fresh guest attestation and print the policy digest for the roster.
AWS_PROFILE="$MEMBER_PROFILE" just nitro-verify task.json "$ENDPOINT" \
  "$KEY_ARN" "$VERIFIER_PROFILE"
```

Build a local S3 roster with the role ARNs, role IDs, and verified human
key fingerprints. For the guest entry, use `nitro_policy_sha256` in place
of `key_fingerprint`, with the `policy_sha256` printed by this participant's
verification command. [S3 roster format][s3-enrollment]

Use the same policy on the client before peering. The researcher uses
`login_ds` in place of `login_do` and names their client `ds`.

```python
from syft_enclaves import login_do
from syft_enclaves.attestation import NitroAppraisalPolicy
from syft_rds import S3ConnectionConfig

guest = "enclave@example.org"

policy = NitroAppraisalPolicy(
    expected_email=guest,
    expected_data_owners=("alice@example.org", "bob@example.org"),
    expected_pcr17=pcr17,  # Derived on this machine.
    kms_key_arn=my_verifier_key_arn,
)

storage = S3ConnectionConfig(
    region="us-east-1", bucket=bucket, roster_path=roster_path,
    profile=my_member_profile,
)

me = login_do(my_email, storage=storage, key_file=my_key_file, sync=False)

me.attest_nitro_peer(
    guest, endpoint=endpoint, policy=policy, kms_profile=my_verifier_profile,
)

me.add_peer(guest)
me.wait_until_peered(guest)
```

## Exercise the job and restart

Attested bindings last at most five minutes. Repeat `attest_nitro_peer` on
the sending client before sharing private data, submitting, or approving
if its binding has expired.

1. The researcher calls `ds.add_peer(owner_email)` for each owner. On
   their own client each owner calls `me.load_peers()`, then
   `me.approve_peer_request(researcher_email)`. Each client syncs until
   `wait_until_peered` returns for the other party.
2. Each owner publishes a mock file and shares a synthetic input with the
   guest.

   ```python
   import secrets
   from pathlib import Path

   private, mock = Path("trial-private.txt"), Path("trial-mock.txt")
   private.write_text(secrets.token_hex(32))
   mock.write_text("public preview")
   me.create_dataset("input", mock, private, users=[researcher_email, guest])
   me.share_private_dataset("input", guest)
   me.sync()
   ```

3. On the researcher's machine, save the following as `main.py`. Use the
   configured owner handles. This job returns only a digest.

   ```python
   from hashlib import sha256
   from pathlib import Path

   import syft
   import yaml

   digest = sha256()

   for owner in ("alice@example.org", "bob@example.org"):
       path = syft.resolve_dataset_file_path("input", owner_email=owner)
       digest.update(Path(path).read_bytes())
   
   Path("outputs/result.yaml").write_text(yaml.safe_dump(digest.hexdigest()))
   ```

4. The researcher submits the job. Each owner reviews `job.code`
   before running `me.approve_job(job)`. After both approve, the researcher
   reads the digest from `result.yaml`.

   ```python
   # Researcher
   ds.sync()

   ds.submit_python_job(
       guest, "main.py", "digest", dependencies=["pyyaml"],
       datasets={email: ["input"] for email in policy.expected_data_owners},
   )

   # Each owner, on their own machine
   job = me.wait_until_has_job("digest", where=lambda j: j.can_approve)
   me.approve_job(job)

   # Researcher, after all owners approve
   result = ds.wait_until_has_job(
       "digest", where=lambda job: bool(job.output_paths),
   )
   
   print(result.output_paths[0].read_text())
   ```

If the guest restarts mid-trial, re-attest and re-establish peering. Owners
re-share their private inputs. The researcher calls
`ds.reprovision_pending_job(job)` with the retained pending submission. Both
owners review and approve the new job handle when `can_approve` is true.

## Tear down

From `packages/syft-enclave`, each verifier administrator deletes their
stack. The operator then destroys the runtime and registry, including
the disposable bucket and images.

```sh
# Delete the participant's verifier stack and schedule its KMS key for deletion.
AWS_PROFILE="$OWNER_ADMIN" just nitro-delete-verifier "$STACK"

# Destroy the trial runtime, network, and storage to stop ongoing charges.
just nitro-teardown /absolute/path/trial.tfvars

# Delete the disposable ECR repository and its images to end storage charges.
just nitro-delete-registry "$REPO" true
```

Confirm that the ECS task and its parent instance terminated and that both
Terraform states are empty.

[s3-enrollment]: ../../../docs/aws-s3.md#enroll-identities
