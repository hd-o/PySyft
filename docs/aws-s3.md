# Use S3 for a researcher and data owner

A collaboration uses one general-purpose S3 bucket. Each participant uses an
IAM role and keeps a local Syft identity key. The data owner reviews and runs
jobs on their own machine. The example below uses the standard AWS partition
and `us-east-1`.

## Provision the collaboration

Use Terraform 1.5 or later and a provisioning principal that can manage the
collaboration bucket and its IAM roles and policies. Choose a globally unique
bucket name. In `infra/aws/s3`, write a local `terraform.tfvars` with the
principals allowed to assume each role.

```hcl
bucket_name = "example-research-collaboration"
participants = {
  "owner@example.org" = "arn:aws:iam::111122223333:role/research-owner"
  "ds@example.org"    = "arn:aws:iam::444455556666:role/research-scientist"
}
pairs = [["owner@example.org", "ds@example.org"]]
```

```sh
export AWS_REGION=us-east-1
terraform init
terraform plan -out=collaboration.tfplan
terraform apply collaboration.tfplan
terraform output -json roles
```

The output gives the role ARN and unique IAM role ID for each participant.
For cross-account enrollment, the participant's source principal also needs
permission to assume that role. Keep Terraform state with the operator.

Each member can read, write, list, and clean up its own private prefix and
outgoing pair prefixes. Each recipient can list and read its incoming pair
prefix. Adding a pair to Terraform makes the mailbox available. The
participants approve the relationship in PySyft.

## Enroll identities

From this checkout, install the SDK with `uv sync --extra aws` and start
Python with `uv run --extra aws python`. For each participant, configure
a refreshable role profile in `~/.aws/config`. For
example, `research-login` is the local source profile and `role_arn` is the
role Terraform created for the scientist.

```ini
[profile syft-scientist]
source_profile = research-login
role_arn = arn:aws:iam::111122223333:role/syft-s3-member-EXAMPLE
region = us-east-1
```

On their own machine, each participant generates or loads a key file and
shares its printed fingerprint through a trusted channel.

```python
from syft_rds import prepare_s3_identity

print(prepare_s3_identity("ds@example.org", "credentials/ds-key.json"))
```

Keep a backup of the key file outside the SyftBox. Give each client a locally
trusted `credentials/roster.json` with itself and its authorized peers. Combine
verified fingerprints with the operator's role bindings. Replace every
placeholder below with the actual enrollment value.

```json
{
  "version": 1,
  "members": [
    {
      "id": "owner@example.org",
      "provider": "aws",
      "role_arn": "arn:aws:iam::111122223333:role/syft-s3-member-OWNER",
      "role_id": "OWNERROLEID",
      "key_fingerprint": "<64 hexadecimal digits from the owner>"
    },
    {
      "id": "ds@example.org",
      "provider": "aws",
      "role_arn": "arn:aws:iam::111122223333:role/syft-s3-member-SCIENTIST",
      "role_id": "SCIENTISTROLEID",
      "key_fingerprint": "<64 hexadecimal digits from the scientist>"
    }
  ]
}
```

## Peer and run an analysis

Use the participant's local profile, key, and roster on each machine.

```python
from pathlib import Path

from syft_rds import S3ConnectionConfig, login_ds

storage = S3ConnectionConfig(
    bucket="example-research-collaboration",
    region="us-east-1",
    roster_path=Path("credentials/roster.json"),
    profile="syft-scientist",
)
ds = login_ds(
    "ds@example.org", storage=storage, key_file="credentials/ds-key.json"
)
ds.add_peer("owner@example.org")
```

When the same handle has both Google and AWS enrollments, pass the explicit
binding as the first argument to login or `add_peer`. For AWS, this is a
dictionary containing `id`, `provider="aws"`, and `role_arn`.

The owner calls `login_do` with their own configuration and key file.
After the request arrives, call the following on the indicated clients.
The two syncs complete the signed challenge exchange.

```python
do.load_peers()
do.approve_peer_request("ds@example.org")
ds.sync()
do.sync()
```

The owner can now call `create_dataset(..., users=["ds@example.org"])`.
The scientist syncs to discover mock files and uses `submit_python_job`.
The owner syncs, reviews the pending job, calls `job.approve()`, and runs it
with `do.run_job(job, share_outputs_with_submitter=True, sync=True)`. The
scientist syncs to retrieve the authorized output. Private dataset files
stay on the owner's machine. Keep an independent backup of these files.
See the [ordinary job workflow](workflow.md).

To reject a pending request, use `reject_peer_request(email)`. To withdraw
an accepted AWS relationship, use `revoke_peer(email)`. The peers must
request and approve again. Revocation removes grants on the transport.
Readers can retain anything they already downloaded. Revoke a peer before
removing its handle from the roster so PySyft can withdraw its reader copies.
To approve a new peer identity key, independently confirm its fingerprint,
update the local roster, and log in again. The participant replacing its own
key should back up the files it needs and clear its old SyftBox with the old
key, then log in with the replacement and submit a fresh request. If the old
key is lost, the operator can clear that member's private and outgoing
prefixes after independently confirming its replacement enrollment.

## Recovery, cost, and cleanup

Keep the roster in a writable local directory. PySyft stores the latest
authenticated peer decisions in `.syft-s3-enrollment/` beside it. Keep this
directory with the trusted roster and key backup, outside the SyftBox. A
restart with this enrollment can recover from S3. If the trusted decisions
are lost, request and approve the peer again before releasing new data.
The owner also needs its private source files.
A replacement key cannot decrypt earlier recovery state. For a role mismatch,
check the selected profile with `aws sts get-caller-identity` and confirm the
role ID against the operator's output. Recreating an IAM role changes its
role ID even when its ARN is reused.

PySyft encrypts peer messages and saved sync state with participant keys.
The operator controls availability and retention and can observe handles,
object names and sizes, and timing. Mock datasets are intended for disclosure
to authorized readers. S3 bills for storage, requests, and applicable data
transfer. Keep trial files small and remove the trial when finished.

To remove one participant's SyftBox and outgoing objects, use that
participant's `delete_syftbox(broadcast_delete_events=False)`. Retain their
key file before cleanup. For deployment teardown, the operator empties the
dedicated bucket and runs `terraform destroy`. Set `force_destroy = true`
only when creating a disposable trial whose contents can all be deleted.

## Run the transport checks

Run `just test-aws` for the simulated collaboration and failure tests. To
repeat the real S3 check, create a dedicated empty bucket with the module.
Use the handles `owner@s3.test`, `scientist@s3.test`, and `observer@s3.test`.
Authorize the owner/scientist pair. Give the observer no pairs. Configure
profiles named `phase1-owner`, `phase1-scientist`, and `phase1-observer` to
assume the corresponding roles. The default profile is the trial operator.

From the checkout, export the module's outputs to a temporary configuration
file and run the live test. It creates synthetic inputs, checks checkpoint
recovery and access denial, and removes the researcher's state.

```sh
export SYFT_S3_TRIAL="$(mktemp)"
terraform -chdir=infra/aws/s3 output -json |
  jq --arg region "$AWS_REGION" \
    '{bucket: .bucket.value, roles: .roles.value, region: $region}' \
    > "$SYFT_S3_TRIAL"
uv run --locked --extra aws pytest -n auto \
  'tests/aws/test_s3_collaboration.py::test_s3_job_and_cold_restart[live]'
terraform -chdir=infra/aws/s3 destroy
```

The final destroy command empties the test bucket when its Terraform
configuration selected `force_destroy = true`.
