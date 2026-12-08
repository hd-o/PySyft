# Trial an AWS Nitro Sandbox with PySyft

This reference deployment runs one ECS Managed Instances confidential task in
`us-east-1`. One researcher submits an ordinary Python job to the enclave.
Two data owners independently attest its keys and approve the exact code. S3
carries encrypted messages between the four scoped IAM roles.

**ECS passed the hardware trials on December 8, 2026.** On a real
`m7i.2xlarge`, two owner clients independently verified the signed
measurements, fresh challenges, guest keys, owner roster, and ECS signer.
The production guest ran an ordinary Python job with dependencies from the
image. The researcher received the expected digest after both approvals.
Only the named log reader received the synthetic private log.

A second operator built commit `79756a8322` from a clean checkout and
verified all 89 wheels against the lock and workspace sources. The operator
stopped the guest after one approval. Both owners verified fresh keys under
the same task policy. The owner's client refused the old review, and the
researcher's client refused an edited submission. The replacement recovered
the queued private data and completed the original job after both owners
approved it again. Each owner retained their input after logging
back in. The full hardware restart test passed in 558 seconds. The trial
used separate participant roles and keys on one operator host.

The operator found neither private input nor the protected output digest
in the second trial's S3 scan or its 297 reassembled participant TCP
streams. The streams included the expected public health responses.
The first trial also checked both private markers against the EC2 console,
decoded host logs, and 1.99 GB of changed host disk blocks and their
neighbors. The markers were absent from those surfaces. Run
`just test-nitro` at the repository root for the offline checks.

## Prepare the trial

Use a paid-plan AWS account with capacity for an On-Demand `m7i.2xlarge`
(8 standard vCPUs). Check headroom before deploying. You need two existing
public subnets in different availability zones in one VPC, a vacant private
subnet CIDR, and the public IPv4 CIDRs of the verifiers. Terraform creates
a private task subnet, a NAT gateway, and an allowlisted load balancer.

The December 2026 regional EC2 and ECS rates totaled about $0.45 per
node-hour. Four hours on one host costs about $1.81 for compute. Also budget
for NAT, the load balancer, public IPv4 addresses, EBS, ECR, S3, and KMS.
Include idle time through teardown. The second trial used one parent for
about 15 minutes. The operator estimated $0.22–$0.31 for that deployment
through teardown, with final billing pending. Both Terraform states were
empty after teardown. Price both runs before starting.
[AWS pricing](https://aws.amazon.com/ecs/managed-instances/pricing/)

Install Python 3.12, uv, just, Terraform 1.5 or later, AWS CLI v2, Docker
with Buildx, jq, and OpenSSL. The pinned policy generator supports Linux
x86-64 and arm64. From the checkout root, install the participant client.
Keep participant credentials and Terraform state outside source control.

```sh
uv sync --locked --package syft-enclave --extra nitro
cd packages/syft-enclave
just nitro-install-policy-tool "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$PATH"
export AWS_REGION=us-east-1
just nitro-preflight
```

Each participant generates an identity on their own machine. Keep the key
file private and give the operator its fingerprint, email, and source IAM
role ARN via an authenticated channel. Follow the S3 guide for refreshable
AWS profiles. [S3 enrollment](../../../docs/aws-s3.md)

```python
from syft_rds import prepare_s3_identity

print(prepare_s3_identity("alice@example.org", "alice.key.json"))
```

## Build and deploy

From `packages/syft-enclave`, create a dedicated private registry. Replace
`$REPO` with its repository name. The `true` flag permits deletion of images
when this disposable registry is destroyed.

```sh
just nitro-create-registry "$REPO" true
uri=$(terraform -chdir=aws/registry output -raw repository_url)
aws ecr get-login-password | docker login --username AWS --password-stdin \
  "${uri%%/*}"
docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
  -f aws/Dockerfile -t "$uri:trial" --push ../..
digest=$(aws ecr describe-images --repository-name "$REPO" \
  --image-ids imageTag=trial --query 'imageDetails[0].imageDigest' \
  --output text)
echo "$uri@$digest"
```

Use the emitted single-platform image digest in a local `trial.tfvars`.
Supply real subnet IDs, IAM principals, and the independently obtained
fingerprints. This example authorizes two owners and one researcher.
For a one-owner deployment, set `data_owners = ["alice@example.org"]`
and omit Bob from `participants`. Give each verifier the same one-owner
list in `expected_data_owners` and use only Alice's handle in the sample
job. The guest requires approval from every configured owner, so Alice's
approval is enough to run the job.

```hcl
name           = "syft-nitro-trial"
region         = "us-east-1"
bucket_name    = "<globally unique disposable bucket>"
vpc_id         = "<existing VPC>"
public_subnets = ["<public subnet A>", "<public subnet B>"]
private_cidr   = "<unused subnet CIDR inside that VPC>"
verifier_cidrs = ["<verifier IPv4>/32"]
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
just nitro-deploy /absolute/path/trial.tfvars
just nitro-task > task.json
terraform -chdir=aws output -json roles
terraform -chdir=aws output -raw endpoint
```

Configure each participant's AWS profile to assume their own role from
`roles`. Each member can read the pinned private image. Perform the ECR
Docker login above on each verifier's machine using its member profile.
The generator reads the login under `~/.docker/config.json` and requires
the registry's `auths` entry. Use `/health` to check guest startup. ECS service
events explain placement failures. Destroy a trial that cannot place a task.

## Independently verify and enroll the guest

On **each participant's machine**, review the task JSON against the agreed
image digest, bucket, guest email, owner handles, role IDs and public-key
fingerprints in the guest roster. Check the entrypoint, environment,
container set, and task settings. Derive PCR17 from these reviewed inputs.
This measurement covers the ECS task admission policy. Keep a copy of
the inputs and measurement independently of the infrastructure operator.

```sh
ecs-nitro-sandbox-genpolicy --task-definition task.json --output policy
just nitro-policy task.json
AWS_PROFILE="$OWNER_ADMIN" just nitro-create-verifier \
  "$STACK" "$VERIFIER_ROLE" "$ADMIN_ARN" task.json
```

Inspect the generated policy for the agreed image digest, command
`/bin/bash /app/start.sh`, working directory `/app`, and user `0:0`.
Check the image's offline installer settings, including `UV_OFFLINE`,
`UV_NO_INDEX`, and `UV_NO_BUILD`, and its wheel directory
`/opt/syft/wheels`. Verify the exact task environment and separate
participant fingerprints before creating a verifier key.

Use a separate verifier stack per participant. Its administrator and
verifier role belong to that participant's trusted AWS account. KMS requires
a principal in that account to read the verifier key policy.
The KMS policy explicitly denies key generation for any other signer or
policy. The participant verifies the AWS COSE signature and chain locally,
then presents the same challenged document to KMS. AWS maps the rotating ECS
signing certificate to `ecs.amazonaws.com`. A failed lookup blocks release.
[ECS signer rotation](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-nitro-enclave.html)

```sh
AWS_PROFILE="$MEMBER_PROFILE" just nitro-verify task.json "$ENDPOINT" \
  "$KEY_ARN" "$VERIFIER_PROFILE"
```

Build each participant's local S3 roster from the agreed roles and key
fingerprints. For the guest entry, replace `key_fingerprint` with
`nitro_policy_sha256`. Set it to the `policy_sha256` value
printed by that participant's verification command.
Each participant's KMS key ARN contributes to their own policy digest.
The guest's self-entry in the measured task uses a boot-generated key.

Use that same policy with the **sending client** before peering. Run this
on each owner and the researcher, using `login_ds` for the researcher.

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

Pair the researcher with each configured owner. Each owner registers a synthetic
dataset with a mock and a private file, grants mock access to the researcher
and guest, then calls `share_private_dataset(tag, guest)`. The researcher
syncs and uses `submit_python_job` with the owners' dataset tags. The owners
inspect the submitted files and use `approve_job` on their respective copies.
The researcher can sync and read the output once every owner has approved.
Named readers get logs only when all owners agree. Each participant can run
the following on their own workstation.

1. The researcher calls `ds.add_peer(owner_email)` for each owner. On
   their own client each owner calls `me.load_peers()`, then
   `me.approve_peer_request(researcher_email)`. Each client syncs until
   `wait_until_peered` returns for the other party.
2. Each owner creates one synthetic input. Retain the source marker locally
   for inspection after the run.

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

4. The researcher submits the job. Each owner inspects the received code
   before approving. With two owners, pause after the first approval and
   confirm on the other owner's client that the job is pending.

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
   result = ds.wait_until_has_job("digest", where=lambda j: bool(j.output_paths))
   print(result.output_paths[0].read_text())
   ```

The guest installs named job dependencies offline from the deployment's
wheel set. Single scripts and folders can use packages from this set. For a
project, declare package names and version constraints in `pyproject.toml`.
Use the deployment lock for resolution. The Nitro runner rejects job-supplied
lockfiles, source overrides, local wheel paths, and build backends.
The image build authenticates registry wheels against `uv.lock` and builds
workspace wheels from the checkout. Guest startup and the job runner verify
the wheel set and its digests before use.
To add a dependency, update the deployment's locked wheel set, rebuild the
image, and have each participant verify the new task policy.

A binding lasts at most five minutes. Call `attest_nitro_peer` again to renew
it. Failed private shares stay encrypted in the owner's local enrollment
directory and retry during sync. After a guest replacement, re-attest and
re-establish peering. Each owner restores the mock catalog during sync
using their current read permissions and grant records. Re-share already
delivered private datasets from their owners. When upgrading an older
Nitro enrollment, reissue explicit mock access with
`share_dataset(tag, [guest])` so the owner has a current grant on record.
For a pending job, the researcher calls
`reprovision_pending_job(job)` with the retained submission. The guest
stores approvals and log-release requests in the job's review directory
under `boots/<guest-key-bundle-digest>/`. Wait until the fresh job handle's
`can_approve` flag is true, then approve it. Keep each owner's private
sources, keys, and enrollment directory for recovery.

For automated regression, one test operator can exercise all three roles
using disposable synthetic identities. Keep production keys with their
respective owners. Use a clean deployment and set
`SYFT_NITRO_TRIAL` to a local JSON file with `region`, `bucket`, `endpoint`,
`guest`, `owners` (two emails), `researcher`, and `participants`. Under
each participant email supply `profile`, optional `kms_profile`, and absolute
paths for `roster`, `key`, and `policy`. The policy file contains the fields
passed to `NitroAppraisalPolicy` above. The test uses the operator's default AWS
profile for a final scan of the disposable bucket.

```sh
cd ../..
uv run --locked --all-packages --extra nitro pytest -n auto \
  tests/aws/test_nitro_job.py::test_live_nitro_job
```

To repeat the restart check, add `restart_signal` to the trial JSON. Set
it to a new local file path shared with the trial operator. The test writes
that file after one approval, with a private share queued under a rejected
attestation. Once the signal appears, confirm the one running task in the
disposable service and stop it. The service starts a replacement at the same
revision. The test waits for new attested keys and fresh approvals.

```sh
aws ecs list-tasks --cluster "$NAME-capacity" --service-name "$NAME"
aws ecs stop-task --cluster "$NAME-capacity" --task "$TRIAL_TASK_ARN" \
  --reason "Disposable Syft guest replacement test"
```

The test creates synthetic secrets and verifies the result, log readers,
and bucket contents. For hardware qualification record the task and
instance IDs, image digest, PCR17, and UTC time window. Collect the EC2
console output, available operator logs, host-visible storage and traffic
captures during that window. Keep raw artifacts with the authorized trial
operator. Search using the disposable markers, then share scrubbed results.
For example, decompress the relevant artifacts, reassemble TCP streams,
and run `rg -aFl -f trial-private.txt captures/` locally. Include a known
public value in the capture window as a positive control. Record
which surfaces were available and how many artifacts were inspected.
Use EC2 console output and the AWS Managed Instances diagnostic procedure
for parent logs. Keep any unavailable surface outstanding.
[AWS managed instance diagnostics][ecs-diagnostics]

The host can observe
traffic timing, sizes, handles, and object names, interrupt the guest, or
retain encrypted copies. Trust the participant endpoints, the measured
guest, and the code both owners approve.

## Tear down and reproduce

From `packages/syft-enclave`, each verifier administrator removes their own
stack. The operator then removes the task, network, storage, and registry.

```sh
just nitro-delete-verifier "$STACK"
just nitro-teardown /absolute/path/trial.tfvars
just nitro-delete-registry "$REPO" true
```

Confirm that the ECS tasks and parent instances terminated, the NAT gateway,
load balancer, EIP, trial bucket and trial roles were removed, and both
Terraform states are empty. KMS keys have a seven-day deletion window.
Reconcile billed usage after AWS posts it. Have a second operator repeat
from clean state with their own verifier inputs and record their results.

[ecs-diagnostics]: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/troubleshooting-managed-instances-complete.html
