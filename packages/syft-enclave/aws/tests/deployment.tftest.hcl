mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_subnet" {
    defaults = { availability_zone = "us-east-1a" }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn       = "arn:aws:iam::111111111111:role/test-member"
      unique_id = "AROATEST"
    }
  }
  mock_resource "aws_cloudformation_stack" {
    defaults = {
      outputs = {
        Cluster           = "syft-test"
        Capacity          = "syft-test-capacity"
        Subnet            = "subnet-00000000000000000"
        LoadBalancerGroup = "sg-00000000000000001"
        TaskGroup         = "sg-00000000000000002"
        TaskArn           = "arn:aws:ecs:us-east-1:111111111111:task-definition/syft-test:1"
        Target            = "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/syft-test/0000000000000000"
        Endpoint          = "http://example.invalid"
      }
    }
  }
}
mock_provider "external" {
  mock_data "external" {
    defaults = { result = { envelope = "fixture", pcr17 = "test-measurement" } }
  }
}

variables {
  name           = "syft-test"
  bucket_name    = "syft-test-collaboration"
  vpc_id         = "vpc-00000000000000000"
  public_subnets = ["subnet-00000000000000001", "subnet-00000000000000002"]
  private_cidr   = "172.31.254.0/24"
  verifier_cidrs = ["192.0.2.1/32", "192.0.2.2/32"]
  enclave_email  = "enclave@example.org"
  data_owners    = ["a@example.org", "b@example.org"]
  participants = {
    "a@example.org" = { principal_arn = "arn:aws:iam::111111111111:user/a", key_fingerprint = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
    "b@example.org" = { principal_arn = "arn:aws:iam::111111111111:user/b", key_fingerprint = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
  }
  image = "111111111111.dkr.ecr.us-east-1.amazonaws.com/reference@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
}

run "pin_guest_and_owners" {
  command = apply

  assert {
    condition     = jsondecode(aws_cloudformation_stack.task.template_body).Resources.Task.Properties.TrustedExecutionConfiguration.IsolationMode == "CONFIDENTIAL_SANDBOX"
    error_message = "The task must request confidential execution."
  }
  assert {
    condition = (
      local.guest_environment.SYFT_ENCLAVE_ROSTER_SHA256 == sha256(local.guest_environment.SYFT_ENCLAVE_ROSTER_CONTENT) &&
      length(jsondecode(local.roster).members) == 3 &&
      local.guest_environment.SYFT_ENCLAVE_DATA_OWNERS == "a@example.org,b@example.org"
    )
    error_message = "Sign the exact guest roster and configured approvers in the task policy."
  }
}

run "pin_guest_and_single_owner" {
  command = apply

  variables {
    data_owners = ["a@example.org"]
    participants = {
      "a@example.org"          = var.participants["a@example.org"]
      "researcher@example.org" = { principal_arn = "arn:aws:iam::111111111111:user/researcher", key_fingerprint = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" }
    }
  }

  assert {
    condition = (
      local.guest_environment.SYFT_ENCLAVE_DATA_OWNERS == "a@example.org" &&
      toset([for member in jsondecode(local.roster).members : member.id]) == toset(["a@example.org", "researcher@example.org", "enclave@example.org"])
    )
    error_message = "The task must enroll the owner, researcher, and guest with only the owner as approver."
  }
}

run "reject_deployment_without_owners" {
  command = plan

  variables {
    data_owners = []
  }

  expect_failures = [var.data_owners]
}
