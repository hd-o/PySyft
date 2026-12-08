# AWS Nitro + S3 notebook walkthrough

Run one data owner and one researcher from a single AWS sign-in. Each
notebook assumes its own IAM role and uses its own PySyft identity and KMS
verifier key. The [owner][owner] shares synthetic data and approves the
job. The [researcher][researcher] submits Python code and receives the
SHA-256 digest the Nitro guest computes.

## Prepare your machine before signing in

Use Linux on `x86_64` or `aarch64` with Python 3.12, uv, AWS CLI v2.32 or
newer, curl, jq, OpenSSL, and standard shell tools. Run the checks below
as the same user who will deploy the trial.

- Install Terraform 1.5 or newer (below 2.0) and put it on your PATH.
  For the Linux binary, select ARM64 on `aarch64` or AMD64 on `x86_64`.
  [Terraform installation][terraform]
- Install Docker Engine with the Buildx plugin using the instructions
  for your Linux distribution. Set up Docker access for the user running
  the trial. [Docker installation][docker] · [Docker user access][docker-access]

```sh
# Verify Terraform is on PATH so the script can provision the trial.
terraform version

# Check that the Docker CLI can find the Buildx plugin.
docker buildx version

# Start the selected builder and list the platforms it can build for.
docker buildx inspect --bootstrap
```

If `docker buildx version` reports an unknown command, install the
Buildx plugin that matches your Docker installation. If `inspect` reports
permission denied on the Docker socket, configure daemon access for your
user and retry from a fresh login shell. [Docker user access][docker-access]

Check that the builder's `Platforms` includes `linux/amd64`, the
architecture of the Nitro guest. On an ARM64 host, if the builder lacks
`linux/amd64`, try Docker's container driver.

```sh
# Create a builder for AMD64 emulation on this ARM64 host.
docker buildx create --name syft-nitro --driver docker-container

# Select the trial builder for commands run from this terminal.
export BUILDX_BUILDER=syft-nitro

# Start the trial builder and confirm it lists linux/amd64.
docker buildx inspect --bootstrap
```

If `linux/amd64` is still missing, follow Docker's instructions to enable
QEMU or select a native AMD64 builder. Continue to AWS sign-in once both
checks pass. [Docker multi-platform builds][buildx]

## 1. Sign in to AWS

Use a paid-plan AWS trial account with permissions to deploy the
[reference stack][deployment], including IAM, CloudFormation, ECS, EC2,
ECR, S3, KMS, and the regional quota check. The trial runs in `us-east-1`
and needs eight available Standard On-Demand vCPUs for one
`m7i.2xlarge`.

Sign in as an IAM user or role with console access. In the browser,
select the account and principal you intend to use for the trial. If
the CLI prompts for an AWS Region, accept `us-east-1`. On a machine
without a browser, add `--remote` to `aws login` and follow its prompts.

```sh
# Sign in through the browser to create the trial's AWS CLI session.
aws login --profile syft-nitro-login --region us-east-1

# Confirm the session belongs to the intended AWS account and principal.
aws sts get-caller-identity --profile syft-nitro-login --region us-east-1
```

For an account managed through IAM Identity Center, use the same profile
name with these commands instead of `aws login`. In the setup wizard,
select the account and deployment role for the trial.

```sh
# Save the Identity Center account and deployment role in the trial profile.
aws configure sso --profile syft-nitro-login

# Start the Identity Center session so the trial can use that role.
aws sso login --profile syft-nitro-login

# Confirm the session belongs to the intended AWS account and role.
aws sts get-caller-identity --profile syft-nitro-login --region us-east-1
```

Check that the returned account is the intended one. The script shares
this session with Terraform and the two roles through the AWS CLI
credential process. It leaves your sign-in profile in the standard AWS
CLI configuration. [AWS CLI sign-in][sign-in]

The trial uses the default VPC's public subnets and automatically chooses
an unused private subnet range. Check for a default VPC in the trial region.

```sh
# Find the default VPC the trial will use for its public subnets.
aws ec2 describe-vpcs --profile syft-nitro-login --region us-east-1 \
  --filters Name=is-default,Values=true --query 'Vpcs[].VpcId'
```

If the command returns `[]` and this is your trial account, create its
default VPC with the following command. This creates a shared account VPC
that stays available after the notebook trial.

```sh
# Create the missing default VPC so the trial has public subnets.
aws ec2 create-default-vpc --profile syft-nitro-login --region us-east-1
```

## 2. Build and deploy the trial

After completing the [machine setup](#prepare-your-machine-before-signing-in),
use the same terminal to install the notebook environment and the
AWS-signed task policy generator from the repository root. Keep this
terminal open through step 4.

```sh
# Install the locked Nitro and Jupyter dependencies with Python 3.12.
uv sync --python 3.12 --locked --package syft-enclave --extra nitro --group dev

# Save the local trial path for the later review and launch commands.
trial_dir="$HOME/.syft/aws-nitro-demo/trial"

# Install the signed policy generator to measure the deployed guest task.
bash packages/syft-enclave/aws/install-policy-tool.sh \
  "$HOME/.syft/aws-nitro-demo/bin"

# Build the pinned image and deploy the ECS guest, bucket, and IAM roles.
uv run --locked --package syft-enclave --extra nitro --group dev \
  python notebooks/enclave/aws/trial.py deploy
```

The script runs the AWS preflight and creates both local identity keys.
If the preflight prints `Account plan unavailable`, check the account's
eligibility in the AWS Billing console. The script still checks the vCPU
quota and instance availability.

The script builds the guest, pins its ECR image digest, creates a trial
bucket with scoped IAM roles, and deploys one confidential ECS task.
It allowlists this machine's public IPv4 for the attestation endpoint.
Review the Terraform plans and type `yes` for the registry and runtime.
The trial starts incurring charges once it provisions AWS resources.
If deploy fails after creating `$trial_dir/operator.json`, run the
[teardown step](#6-tear-down-the-trial) before retrying. It also archives
local setup from a failed run that stopped before provisioning.

## 3. Review the task and configure both profiles

Review the deployed task from this terminal. The image digest, bucket,
and owner handle should match the deployment variables. The guest and
both participants' role ARNs and IAM role IDs should match `roles.json`.
The two human fingerprints should match `trial.tfvars.json`.

```sh
# Show the approved deployment inputs for comparison with the actual task.
jq '{image, bucket_name, enclave_email, data_owners, participants}' \
  "$trial_dir/trial.tfvars.json"

# Show the enrolled role ARNs and IDs to check against the guest roster.
jq . "$trial_dir/roles.json"

# Show the deployed image and environment to verify what the guest will run.
jq -r '.containerDefinitions[0].image,
  (.containerDefinitions[0].environment[] | "\(.name)=\(.value)")' \
  "$trial_dir/task.json"
```

Then configure verification for both notebooks. The script checks the
guest health endpoint and uses each participant profile to derive PCR17
from the reviewed task and pinned image. It gives each role a scoped KMS
verifier key for that policy and writes the profile, endpoint, PCR17, and
key ARN to the local files the notebooks read. Check the STS identities
with the generated CLI profiles.

```sh
# Measure the reviewed task and write each notebook's verifier settings.
uv run --locked --package syft-enclave --extra nitro --group dev \
  python notebooks/enclave/aws/trial.py configure

# Confirm the generated owner profile assumes the enrolled owner role.
AWS_CONFIG_FILE="$trial_dir/aws-config" \
  AWS_SHARED_CREDENTIALS_FILE="$trial_dir/aws-credentials" \
  aws sts get-caller-identity --profile syft-nitro-owner

# Confirm the generated researcher profile assumes the other enrolled role.
AWS_CONFIG_FILE="$trial_dir/aws-config" \
  AWS_SHARED_CREDENTIALS_FILE="$trial_dir/aws-credentials" \
  aws sts get-caller-identity --profile syft-nitro-researcher
```

The returned `assumed-role` ARNs and the role IDs at the start of
`UserId` should differ. Terraform state and the generated profiles stay
under `$trial_dir`. The notebooks use separate application identities,
with a common AWS administrator for this single-machine trial.

## 4. Open the notebooks

Launch Jupyter with the generated AWS configuration. Keep Jupyter running
on the same machine where you ran `deploy` so the endpoint allowlist
applies. The two notebooks can share a kernel.

```sh
# Open Jupyter with the scoped profiles so each notebook can assume its role.
AWS_CONFIG_FILE="$trial_dir/aws-config" \
  AWS_SHARED_CREDENTIALS_FILE="$trial_dir/aws-credentials" \
  uv run --locked --package syft-enclave --extra nitro --group dev \
  jupyter lab notebooks/enclave/aws
```

Open the [owner notebook][owner] and the [researcher notebook][researcher]
in JupyterLab. Select the `Python 3 (ipykernel)` kernel from this
environment. To share one kernel, select the owner's running kernel when
opening the researcher notebook. Run **Load your trial identity** in each
notebook. The cells use the local keys and configuration created in steps
2 and 3.

## 5. Run the job

1. In both notebooks, run **Verify and peer with the guest**. The
   researcher also sends a peer request to the owner.
2. In the owner notebook, run **Approve researcher peering**. In the
   researcher notebook, run **Complete owner peering**.
3. In the owner notebook, run **Publish the synthetic dataset**. Save
   the expected digest for comparison after the job runs.
4. In the researcher notebook, run **Review the mock and submit the
   job**. Note the generated job name printed after submission.
5. In the owner notebook, run **Review and approve the job**. Refresh
   the list if the job has yet to arrive. Enter the number beside the
   generated name when prompted. Read the code and requested output
   access before running the approval cell.
6. In the researcher notebook, run **Read the approved output**. Compare
   the result with the owner's expected digest.

If a wait times out, complete the preceding step in the other notebook and
rerun the wait cell. The notebooks renew the attested binding before
private sharing, submission, and approval. If the guest restarts midway,
follow the [guest restart instructions][restart].

### Run another job

While the same guest is running, repeat steps 4–6 for each test on the
shared dataset. The researcher generates a new name for each submission
and uses it to look up the output. Tear down the trial after the last test.

## 6. Tear down the trial

Stop Jupyter. From the repository root, run the command below and confirm
the Terraform destroy plans. It removes the verifier stacks, ECS deployment,
trial bucket and network, and image registry. AWS schedules the verifier
keys for deletion after seven days.

```sh
# Tear down the trial resources to stop ongoing AWS charges.
uv run --locked --package syft-enclave --extra nitro --group dev \
  python notebooks/enclave/aws/trial.py destroy
```

If your sign-in expired, rerun the login command in step 1 using the same
account and IAM principal. The script archives the local Terraform records
after cleanup. PySyft identity keys stay under `~/.syft/aws-nitro-demo/owner`
and `~/.syft/aws-nitro-demo/researcher`. Each participant's local SyftBox
files stay in the workspace printed by its notebook at login.

[owner]: 1.%20DO-data-owner.ipynb
[researcher]: 2.%20DS-researcher.ipynb
[sign-in]: https://docs.aws.amazon.com/signin/latest/userguide/command-line-sign-in.html
[terraform]: https://developer.hashicorp.com/terraform/install
[docker]: https://docs.docker.com/engine/install/
[docker-access]: https://docs.docker.com/engine/install/linux-postinstall/
[buildx]: https://docs.docker.com/build/building/multi-platform/
[deployment]: ../../../packages/syft-enclave/aws/README.md#prepare-the-trial
[restart]: ../../../packages/syft-enclave/aws/README.md#exercise-the-job-and-restart
